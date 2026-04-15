<div align="center">

<img src="frontend/public/logo.png" alt="SecureScan" width="80" />

# SecureScan

### Security Orchestration Platform for Modern Development Teams

[![CI Pipeline](https://github.com/GabrielSaint-Louis/securescan-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/GabrielSaint-Louis/securescan-platform/actions/workflows/ci.yml)
[![CD Pipeline](https://github.com/GabrielSaint-Louis/securescan-platform/actions/workflows/cd.yml/badge.svg)](https://github.com/GabrielSaint-Louis/securescan-platform/actions/workflows/cd.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](https://python.org)
[![Django 5.1](https://img.shields.io/badge/Django-5.1-092E20?logo=django&logoColor=white)](https://djangoproject.com)
[![Next.js 15](https://img.shields.io/badge/Next.js-15-000?logo=next.js&logoColor=white)](https://nextjs.org)
[![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev)
[![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)](https://postgresql.org)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docker.com)

<br />

<img src="https://img.shields.io/badge/SAST-7_Analyzers-0d1117?style=for-the-badge&labelColor=1a7f37" alt="SAST" />
<img src="https://img.shields.io/badge/DAST-8_Modules-0d1117?style=for-the-badge&labelColor=d29922" alt="DAST" />
<img src="https://img.shields.io/badge/PWN-Full_Pentest-0d1117?style=for-the-badge&labelColor=cf222e" alt="PWN" />
<img src="https://img.shields.io/badge/AI-4_Providers-0d1117?style=for-the-badge&labelColor=8957e5" alt="AI" />
<img src="https://img.shields.io/badge/OWASP-Top_10_2025-0d1117?style=for-the-badge&labelColor=0969da" alt="OWASP" />

<br /><br />

**SecureScan doesn't reinvent security tools — it orchestrates them.**<br />
7 open-source analyzers, 8 DAST modules, automated pentesting, infrastructure scanning,<br />
and multi-provider AI remediation — unified in a single DevSecOps platform.

<br />

[Getting Started](#-getting-started) &nbsp;&bull;&nbsp; [Architecture](#-architecture) &nbsp;&bull;&nbsp; [Features](#-features) &nbsp;&bull;&nbsp; [Wiki](#-wiki) &nbsp;&bull;&nbsp; [Contributing](#-contributing)

</div>

<br />

---

<br />

## Preview

<div align="center">
<table>
<tr>
<td align="center"><strong>Dashboard</strong></td>
<td align="center"><strong>Scan Results</strong></td>
</tr>
<tr>
<td><img src="design/design/maquettes/Dashboard.png" alt="Dashboard" width="400" /></td>
<td><img src="design/design/maquettes/Scan.png" alt="Scan Results" width="400" /></td>
</tr>
<tr>
<td align="center"><strong>PDF Report</strong></td>
<td align="center"><strong>Project View</strong></td>
</tr>
<tr>
<td><img src="design/design/maquettes/PDF.png" alt="PDF Report" width="400" /></td>
<td><img src="design/design/maquettes/Projet.png" alt="Project" width="400" /></td>
</tr>
</table>
</div>

<br />

## Highlights

<table>
<tr>
<td width="50%">

### Why SecureScan?

Most teams use 5+ disconnected security tools. Results live in different dashboards, formats conflict, and vulnerabilities slip through the cracks.

SecureScan acts as an **orchestration layer** — it runs the right analyzers for each language, normalizes every finding to a common model, maps them to OWASP Top 10 2025, and provides AI-powered remediation with one click.

</td>
<td width="50%">

### By the Numbers

| Metric | Value |
|--------|-------|
| Lines of code | **33,000+** |
| Source files | **300+** |
| Test files | **23** |
| SAST analyzers | **7** |
| DAST modules | **8** |
| AI providers | **4** |
| Supported languages | **Python, JavaScript, TypeScript, Go, Java, Ruby, PHP, C/C++** |

</td>
</tr>
</table>

<br />

## Features

### Security Scanning

<table>
<tr>
<td width="33%">

**SAST** — Static Analysis

- Semgrep (multi-language rules)
- Bandit (Python)
- ESLint Security plugin
- pip-audit (dependency CVEs)
- Language-specific pattern matching
- Custom rule engine
- False positive detection

</td>
<td width="33%">

**DAST** — Dynamic Testing

- SQL Injection testing
- XSS detection (reflected & stored)
- Local File Inclusion (LFI)
- Open Redirect validation
- CORS misconfiguration check
- Directory bruteforce
- SSL/TLS audit
- Security headers analysis

</td>
<td width="33%">

**PWN** — Automated Pentest

- Nmap service enumeration
- Nuclei vulnerability scanning
- SSLyze certificate analysis
- Technology fingerprinting
- Infrastructure reconnaissance
- Full pentest report (PDF)

</td>
</tr>
</table>

### AI-Powered Remediation

| Provider | Capabilities |
|----------|-------------|
| **OpenAI** (GPT-4) | Auto-fix generation, code explanation, exploit PoC |
| **Google Gemini** | Vulnerability analysis, fix suggestions |
| **Groq** (Llama) | Fast inference for real-time chat assistance |
| **Mistral** | European-hosted alternative, GDPR-friendly |

- One-click auto-fix with diff preview
- Security chatbot for contextual Q&A
- Exploit proof-of-concept generation
- Mega-fix: batch remediation across multiple findings
- Pattern-based fixes for common vulnerability classes

### Platform Features

<table>
<tr><td>

- **Real-time progress** — WebSocket-based scan tracking with live updates
- **OWASP mapping** — Every finding is classified against OWASP Top 10 2025
- **CVSS scoring** — Severity quantification with confidence levels
- **PDF reports** — Professional security audit reports with executive summary
- **Scan diffing** — Track vulnerability trends between scan runs
- **GitHub App** — Automated PR checks with inline annotations
- **Webhooks** — Notify external systems on scan events
- **API keys** — Programmatic access with scoped permissions
- **Gamification** — Bounty system with leaderboard to incentivize secure coding
- **i18n** — Full English/French internationalization
- **Dark mode** — Native dark theme across the entire UI

</td></tr>
</table>

### Multi-Surface Access

| Surface | Description |
|---------|-------------|
| **Web App** | Full-featured Next.js dashboard with real-time updates |
| **CLI** | `securescan scan <repo>` — CI/CD integration, git pre-commit hooks |
| **VS Code Extension** | In-editor scanning, inline diagnostics, fix panel, findings tree |
| **REST API** | OpenAPI (Spectacular) documented endpoints |
| **GitHub App** | Zero-config PR security checks |

<br />

## Architecture

```
                              ┌──────────────────────────────────────────────┐
                              │              Client Layer                    │
                              │                                              │
                              │   Web App    CLI    VS Code    GitHub App    │
                              └──────┬───────┬────────┬────────────┬────────┘
                                     │       │        │            │
                                     ▼       ▼        ▼            ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                            API Gateway (Nginx)                             │
└────────────────────────────────────┬───────────────────────────────────────┘
                                     │
                    ┌────────────────┴────────────────┐
                    ▼                                  ▼
         ┌──────────────────┐              ┌──────────────────┐
         │   Django REST     │              │   Channels       │
         │   Framework       │              │   (WebSocket)    │
         │                   │              │   Scan progress  │
         │  Auth / Scanner / │              │   Notifications  │
         │  Monitoring / API │              └────────┬─────────┘
         └────────┬─────────┘                        │
                  │                                   │
     ┌────────────┼────────────┐                     │
     ▼            ▼            ▼                     ▼
┌─────────┐ ┌─────────┐ ┌──────────┐        ┌──────────────┐
│ Postgres │ │  Redis  │ │  Celery  │───────▶│  AI Providers │
│   16     │ │    7    │ │  Workers │        │  (4 LLMs)     │
└─────────┘ └─────────┘ │          │        └──────────────┘
                         │ SAST ────│──▶ Semgrep, Bandit, ESLint
                         │ DAST ────│──▶ SQLi, XSS, LFI, Headers
                         │ PWN  ────│──▶ Nmap, Nuclei, SSLyze
                         └──────────┘
```

### Tech Stack

| Layer | Technologies |
|-------|-------------|
| **Frontend** | Next.js 15, React 19, Tailwind CSS 4, Recharts, Motion, Monaco Editor |
| **Backend** | Django 5.1, Django REST Framework, Channels, Celery, drf-spectacular |
| **Database** | PostgreSQL 16, Redis 7 |
| **Security Tools** | Semgrep, Bandit, Nmap, Nuclei, SSLyze, pip-audit |
| **AI** | OpenAI, Google Gemini, Groq, Mistral |
| **Testing** | pytest, Vitest, Playwright, MSW |
| **Infrastructure** | Docker Compose, Nginx, GitHub Actions, GHCR |

<br />

## Getting Started

### Prerequisites

| Requirement | Version |
|-------------|---------|
| Docker & Docker Compose | Latest |
| Node.js | 20+ |
| pnpm | 9+ |
| Python | 3.11+ |
| Poetry | Latest |

### Installation

```bash
# 1. Clone
git clone https://github.com/GabrielSaint-Louis/securescan-platform.git
cd securescan-platform

# 2. Environment
cp .env.example .env
# Edit .env with your API keys (OpenAI, Gemini, etc.)

# 3. Start everything
make setup
```

The app is now running at **http://localhost:3000**.

### Development Workflow

```bash
# Services
make up                # Start containers
make down              # Stop containers
make logs              # Tail all logs
make restart           # Restart all services

# Database
make migrate           # Apply migrations
make makemigrations    # Generate new migrations
make createsuperuser   # Create admin account
make shell             # Django shell

# Quality
make lint              # Ruff (backend) + ESLint (frontend)
make fmt               # Auto-format backend code
make test              # Run all test suites
make test-backend      # pytest only
make test-frontend     # vitest only
make test-cli          # CLI tests only
make test-e2e          # Playwright E2E
```

<br />

## Project Structure

```
securescan-platform/
│
├── backend/                      # Django REST API
│   ├── apps/
│   │   ├── accounts/             # Auth, JWT, GitHub App, API keys, webhooks
│   │   ├── scanner/              # Core scanning engine
│   │   │   ├── services/         # AI autofix, chat, OWASP mapper, PDF reports
│   │   │   ├── tasks/            # Celery workers
│   │   │   │   ├── dast/         # 8 DAST modules
│   │   │   │   └── pwn/          # Nmap, Nuclei, SSLyze, fingerprinting
│   │   │   └── tests/            # Backend test suite
│   │   ├── monitoring/           # Notifications, scan diffing, alerts
│   │   └── bounty/               # Gamification & leaderboard
│   └── config/                   # Settings (dev/prod/test), Celery, ASGI
│
├── frontend/                     # Next.js 15 application
│   ├── src/
│   │   ├── app/                  # App Router (14 pages)
│   │   ├── components/           # 30+ React components
│   │   │   ├── landing/          # Marketing pages
│   │   │   ├── dashboard/        # Charts, widgets
│   │   │   ├── scanner/          # Scan forms, findings, fix panels
│   │   │   ├── layout/           # Sidebar, header, notifications
│   │   │   └── chat/             # AI chatbot
│   │   ├── hooks/                # WebSocket, notifications, scan status
│   │   ├── i18n/                 # EN/FR translations
│   │   └── lib/                  # API client with interceptors
│   └── e2e/                      # Playwright test suite
│
├── cli/                          # Python CLI (pip install)
│   ├── securescan/               # Commands: scan, config, status
│   └── tests/                    # Unit, integration, E2E, functional
│
├── vscode-extension/             # VS Code extension
│   ├── src/
│   │   ├── api/                  # API client & types
│   │   ├── auth/                 # Token management
│   │   ├── commands/             # Scan, auth, finding commands
│   │   ├── scanning/             # Diagnostics, scan manager
│   │   └── views/                # Sidebar, tree view, chat panel
│   └── test/                     # 17 test files (unit/integration/functional)
│
├── nginx/                        # Production reverse proxy
├── design/                       # UML, wireframes, mockups, MCD/MLD
├── .github/workflows/            # CI (7 jobs) + CD (build, push, deploy)
├── docker-compose.yml            # Development environment
├── docker-compose.prod.yml       # Production environment
└── Makefile                      # 20+ developer commands
```

<br />

## CI/CD Pipeline

### Continuous Integration

Every push and pull request triggers **7 parallel jobs**:

| Job | Tool | Target |
|-----|------|--------|
| `backend-lint` | Ruff | Python code style & imports |
| `frontend-lint` | ESLint | TypeScript/React rules |
| `backend-test` | pytest | Django + PostgreSQL + Redis |
| `frontend-test` | Vitest | React component & hook tests |
| `frontend-build` | Next.js | Production build validation |
| `e2e-test` | Playwright | Full browser automation |
| `docker-build` | Compose | Multi-service build check |

### Continuous Deployment

On merge to `main`:

1. **Build** — Docker images for backend, frontend, and nginx
2. **Push** — Publish to GitHub Container Registry (GHCR)
3. **Deploy** — SSH to VPS, pull images, run migrations, restart services

<br />

## Wiki

> Detailed documentation is organized in the following sections.

| Page | Description |
|------|-------------|
| **[Architecture Decision Records](../../wiki/Architecture)** | Why Django + Next.js, Celery over RQ, PostgreSQL over MongoDB |
| **[API Reference](../../wiki/API-Reference)** | OpenAPI endpoints, authentication flow, WebSocket protocol |
| **[Scanner Engine](../../wiki/Scanner-Engine)** | How SAST/DAST/PWN orchestration works, adding custom analyzers |
| **[AI Integration](../../wiki/AI-Integration)** | Multi-provider setup, prompt engineering, auto-fix pipeline |
| **[Deployment Guide](../../wiki/Deployment)** | Production setup, environment variables, SSL, scaling |
| **[Security Model](../../wiki/Security-Model)** | JWT flow, API key scoping, GitHub App permissions, data encryption |
| **[Design System](../../wiki/Design-System)** | Component library, color palette, typography, dark mode |

<br />

## Contributing

We follow a **Git Flow** branching model with **Conventional Commits**.

### Branch Strategy

```
main          ← production-ready, auto-deploys
  └── develop ← integration branch
       ├── feature/scanner-improvement
       ├── fix/auth-token-refresh
       └── docs/api-reference
```

### Commit Convention

```
feat(scanner): add Nuclei integration for CVE scanning
fix(auth): handle expired JWT refresh token gracefully
docs(api): document WebSocket scan progress protocol
test(dast): add SQLi module edge case coverage
ci: add Playwright to CI matrix
refactor(frontend): extract scan form into composable hooks
```

### How to Contribute

1. Fork the repository
2. Create a branch from `develop` — `git checkout -b feature/my-feature develop`
3. Write code and tests
4. Ensure `make lint` and `make test` pass
5. Open a Pull Request against `develop`

<br />

## License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.

<br />

---

<div align="center">

**Built with security in mind, designed for developer experience.**

<br />

<sub>SecureScan &mdash; DevSecOps orchestration platform</sub>

</div>
