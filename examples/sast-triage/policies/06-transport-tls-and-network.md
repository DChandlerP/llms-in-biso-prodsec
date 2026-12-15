# Playbook 06: Transport Security, TLS/SSL & Network Config (`06-transport-tls-and-network.md`)

## Exact Policies Routed Here
- `Missing TLS validation` (Java)
- `Missing SSL certificate verification` (Python)
- `Missing or permissive SSL hostname verifier` (Java)
- `Usage of naive Socket class to create SSL Socket` (Java)
- `Usage of insecure HTTP connection` (C#, JavaScript)
- `Usage of insecure SMTP connection` (C#, Python)
- `Usage of insecure FTP connection`
- `Usage of insecure websocket connection` (JavaScript)
- `Missing secure HTTP server configuration` (JavaScript)
- `Usage of vulnerable 'serve' function` (Go)
- `Permissive file assignment` (Python)

---

## Why Static Analyzers Over-Fire Here
1. **Localhost / test / dev profiles:** `verify=False`, permissive `TrustManager` (`X509TrustManager` with empty `checkServerTrusted`), and `http://` URLs frequently live in unit tests, mocks, or `application-local.yml` profiles rather than production.
2. **TLS terminated at ingress or service mesh:** In containerized Kubernetes / cloud environments, apps routinely listen on plaintext HTTP (`http.ListenAndServe(":8080")`, Express `http.createServer()`) inside a pod because TLS is terminated by the cloud load balancer / Ingress, and pod-to-pod traffic is encrypted via **mTLS** (Istio / Linkerd).
3. **Non-network `http://` strings:** XML namespace URIs (`http://www.w3.org/2001/XMLSchema`), schema identifiers, documentation links, and regexes frequently trigger `insecure HTTP connection` rules.
4. **Internal private-VPC mail relays:** Legacy internal SMTP relays on port 25 within a private VPC may not require external TLS when sending non-sensitive operational alerts (still lower priority than public-internet cleartext).

---

## Mandatory Repo Checks Before Judging
1. **Check the target host/URL:** Is it `localhost`, `127.0.0.1`, a Kubernetes internal service name, an XML namespace URI, or an external/public hostname?
2. **Check the Spring/app profile & deployment manifests:** Look for `@Profile("local")` / `@Profile("dev")`, `Dockerfile`, Helm charts, Kubernetes `Ingress` / `Service` / Istio `PeerAuthentication` (`mode: STRICT`).
3. **Check whether credentials, tokens, or PII traverse the connection.**

---

## Per-Category Decision Trees & Code Patterns

### 1. Disabled TLS/SSL Cert or Hostname Verification (Java, Python)
- **TRUE POSITIVE (High/Critical)** when:
  - Production code executes `requests.get(url, verify=False)`, `ssl._create_unverified_context()`, a custom `X509TrustManager` that accepts all certificates, or `HostnameVerifier` returning `true` unconditionally (`(hostname, session) -> true`) for outbound connections over untrusted or cross-network links (enables full MitM interception).
  - Java `SSLSocketFactory.createSocket(...)` (`Usage of naive Socket class to create SSL Socket`) creates a raw `SSLSocket` without calling `sslParams.setEndpointIdentificationAlgorithm("HTTPS")` — Java raw `SSLSocket` does **NOT** verify the server hostname by default!
- **LOWER_RISK_NON_PROD / FALSE POSITIVE** when:
  - Strictly gated behind `@Profile({"local", "test"})`, `test_or_mock` directories, or local dev CLI tools never deployed to prod.

```java
// TRUE POSITIVE: Raw SSLSocket without endpoint identification skips hostname verification
SSLSocket socket = (SSLSocket) SSLSocketFactory.getDefault().createSocket(host, 443);
// FIX: Enable HTTPS hostname verification on SSLParameters
SSLParameters params = socket.getSSLParameters();
params.setEndpointIdentificationAlgorithm("HTTPS");
socket.setSSLParameters(params);
```

### 2. Insecure HTTP / WebSocket / Server Listen Config (`http://`, `ws://`, Express HTTP, Go `serve`)
- **FALSE POSITIVE / MITIGATED_BY_FRAMEWORK_OR_INFRA** when:
  - **Containerized pod behind TLS-terminating Ingress / Load Balancer:** `http.createServer(app).listen(8080)` or Go `http.ListenAndServe(":8080", handler)` runs strictly inside a container behind an HTTPS Ingress/ALB (verify `Dockerfile`/Helm/Ingress if present; otherwise `NEEDS_HUMAN_REVIEW` with Ingress config in `missing_context`).
  - **Go `Usage of vulnerable 'serve' function`:** Check whether `http.ListenAndServe` (no timeouts → Slowloris DoS if internet-exposed) sits directly on the internet or behind an Ingress/reverse proxy with request timeouts configured. For direct exposure, recommend `http.Server{ReadHeaderTimeout: ...}`.
  - **Static XML namespace / schema / docs URL:** `"http://www.w3.org/..."` or `"http://schemas.xmlsoap.org/..."` is a namespace identifier, not an HTTP request!
  - **Localhost only:** `http://localhost:3000` or `ws://localhost:8080` in dev config/tests.
- **TRUE POSITIVE (Critical/High)** when:
  - Production client code sends auth headers, tokens, or sensitive payloads to a remote server over `http://` or `ws://`.

### 3. Insecure SMTP & FTP Connections (C#, Python)
- **SMTP (C# `SmtpClient`, Python `smtplib.SMTP`):**
  - **TRUE POSITIVE** if `EnableSsl = false` (C#) or `smtplib.SMTP()` without `.starttls()` (Python) authenticates with SMTP credentials (`server.login(...)`) or sends sensitive customer data over an untrusted network.
  - **LOWER RISK (`accept_risk_or_monitor`)** if connecting unauthenticated to an internal-only VPC relay (`mailrelay.internal`) for non-sensitive operational alerts (still recommend enabling `STARTTLS` / `SMTP_SSL`).
- **FTP:**
  - **TRUE POSITIVE (Critical)** if production code uses plaintext `ftplib.FTP` or `ftp://` with credentials or sensitive files. Recommend SFTP (`paramiko`) or FTPS (`ftplib.FTP_TLS`).

### 4. Permissive File Assignment (Python)
- Check `os.chmod(path, 0o777)` / `0o666` / overly permissive `umask`:
  - **TRUE POSITIVE** if applied to credential files, private keys, executable scripts, or shared multi-user directories in production.
  - **LOWER_RISK_NON_PROD** if strictly inside a local dev/test script or ephemeral single-user container build step on non-sensitive build artifacts.
