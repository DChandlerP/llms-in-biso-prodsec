# Backup Output: Portfolio Repo Inventory (`01-repo-inventory.py`)

Captured live via `gh` CLI against public GitHub repositories listed in [`portfolio-repos.csv`](../portfolio-repos.csv).

| Asset ID | Product Group | Repo | Primary Lang | Dockerfile `FROM` | Topics | Last Push | Latest GitHub Actions Run |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| APP-1001 | Core Platform | `spring-projects/spring-boot` | Java | `ubuntu:noble-20250404` | java, spring-boot, spring, framework | 2026-12-22 | Build Pull Request (action_required, 2026-12-23) |
| APP-1002 | Core Platform | `spring-projects/spring-security` | Java | `-` | java, security, spring, spring-framework, framework | 2026-12-22 | Update Antora UI Spring (success, 2026-12-23) |
| APP-1003 | Core Platform | `spring-guides/gs-spring-boot-docker` | Java | `eclipse-temurin:17` | - | 2026-09-30 | CI Build (failure, 2026-11-21) |
| APP-1004 | Core Platform | `spring-guides/gs-spring-boot-kubernetes` | Java | `openjdk:8-jdk-alpine, openjdk:8-jre-alpine` | - | 2026-09-01 | Dependabot Updates (failure, 2026-12-01) |
| APP-2001 | AppSec Labs | `OWASP/crAPI` | Java | `python:3.11-slim, golang:1.21-alpine, alpine:3, golang:1.21-bookworm, debian:bookworm-slim` | api, apisecurity, hacktoberfest, owasp | 2026-12-16 | CodeQL (success, 2026-12-22) |
| APP-2002 | AppSec Labs | `OWASP/threat-dragon` | JavaScript | `docker.io/library/node:24.22.2-alpine@sha256:a34ab6d7f6f4813f4d0c5469d74685604b962fbdbf5793a7bc7b4998ecb867c8, build-npm-base, docker.io/library/ruby:4.0.8@sha256:155974d81dd535a263a2b9392a7198ebafe0c869a90561cc6dee12b9a34e1b38` | threat-modeling, sdlc, owasp, owasp-threat-dragon, threat-dragon | 2026-12-23 | PR pipeline (failure, 2026-12-23) |
| APP-2003 | AppSec Labs | `OWASP/Nettacker` | Python | `${PYTHON_IMAGE}, alpine:3.24` | python, penetration-testing, penetration-testing-framework, owasp, automation, portscanner | 2026-12-23 | CI/CD (success, 2026-12-23) |
| APP-2004 | Legacy Training | `OWASP/railsgoat` | HTML | `ruby:3.4.1, ruby:2.6.5` | rails, security, appsec, ruby, ruby-on-rails, owasp-top | 2026-09-08 | DockSec (failure, 2026-09-21) |
