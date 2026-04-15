<div align="center">

# SecureScan

**Open-source security orchestration platform for modern development teams.**

[![CI](https://github.com/MrMblock/securescan-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/MrMblock/securescan-platform/actions/workflows/ci.yml)
[![CD](https://github.com/MrMblock/securescan-platform/actions/workflows/cd.yml/badge.svg)](https://github.com/MrMblock/securescan-platform/actions/workflows/cd.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

SAST &bull; DAST &bull; Pentest Automation &bull; AI-Powered Remediation &bull; OWASP Top 10 2025

</div>

---

## Overview

SecureScan orchestrates open-source security analyzers into a unified DevSecOps pipeline. It combines static analysis (SAST), dynamic testing (DAST), and automated penetration testing with AI-driven remediation — all accessible through a modern web interface, a CLI, and a VS Code extension.

### Key Capabilities

| Domain | Tools & Modules |
|--------|----------------|
| **SAST** | Semgrep, Bandit, ESLint Security, pip-audit, language-specific analyzers |
| **DAST** | SQLi, XSS, LFI, Open Redirect, CORS, Directory Bruteforce, SSL, Security Headers |
| **Pentest (PWN)** | Nmap, Nuclei, SSLyze, Technology Fingerprinting |
| **AI Remediation** | Multi-provider (OpenAI, Google Gemini, Groq, Mistral) — auto-fix, chat, exploit PoC |
| **Reporting** | PDF export, OWASP mapping, CVSS scoring, scan diffing |
| **Integrations** | GitHub App (PR checks), Webhooks, API keys, VS Code extension |

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌─────────────────┐
│   Next.js    │────▶│  Django REST  │────▶│  PostgreSQL 16  │
│  Frontend    │     │  Framework   │     └─────────────────┘
│  (React 19)  │     │              │────▶┌─────────────────┐
└─────────────┘     │              │     │   Redis 7        │
                    └──────┬───────┘     └─────────────────┘
                           │
                    ┌──────▼───────┐
                    │   Celery     │──── SAST / DAST / PWN workers
                    │   Workers    │──── AI remediation tasks
                    └──────────────┘
```

| Component | Stack |
|-----------|-------|
| Frontend | Next.js 15, React 19, Tailwind CSS 4, Recharts |
| Backend | Django 5.1, DRF, Channels (WebSocket), Celery |
| Database | PostgreSQL 16 |
| Cache / Broker | Redis 7 |
| Infrastructure | Docker Compose, Nginx, GitHub Actions CI/CD |

## Quick Start

### Prerequisites

- Docker & Docker Compose
- Node.js 20+ with pnpm
- Python 3.11+ with Poetry

### Setup

```bash
# Clone the repository
git clone https://github.com/MrMblock/securescan-platform.git
cd securescan-platform

# Copy environment configuration
cp .env.example .env

# Install dependencies and start services
make setup
```

The application will be available at `http://localhost:3000`.

### Development Commands

```bash
make up              # Start all services
make down            # Stop all services
make logs            # Follow container logs
make test            # Run all test suites (backend + frontend + CLI)
make lint            # Lint backend and frontend
make fmt             # Format backend code
make migrate         # Run database migrations
make createsuperuser # Create admin account
```

## Project Structure

```
securescan-platform/
├── backend/              # Django REST API
│   ├── apps/
│   │   ├── accounts/     # Authentication, API keys, GitHub App
│   │   ├── scanner/      # SAST, DAST, PWN orchestration
│   │   ├── monitoring/   # Notifications, scan diffing
│   │   └── bounty/       # Gamification system
│   └── config/           # Django settings, Celery, ASGI
├── frontend/             # Next.js application
│   ├── src/
│   │   ├── app/          # App router pages
│   │   ├── components/   # UI components
│   │   ├── hooks/        # Custom React hooks
│   │   ├── i18n/         # Internationalization (EN/FR)
│   │   └── lib/          # API client, utilities
│   └── e2e/              # Playwright end-to-end tests
├── cli/                  # Python CLI tool
├── vscode-extension/     # VS Code extension
├── nginx/                # Reverse proxy configuration
├── design/               # UML, wireframes, mockups
└── .github/workflows/    # CI/CD pipelines
```

## Testing

```bash
# All tests
make test

# Individual suites
make test-backend    # pytest (Django)
make test-frontend   # vitest (React)
make test-cli        # pytest (CLI)
make test-e2e        # Playwright
```

## CI/CD

The CI pipeline runs on every push and PR to `develop` and `main`:

- **Backend**: Ruff linting + pytest
- **Frontend**: ESLint + vitest + Next.js build + Playwright E2E
- **Docker**: Compose build validation

The CD pipeline deploys to production on merge to `main` via GHCR container registry and SSH deployment.

## Contributing

1. Fork the repository
2. Create a feature branch from `develop` (`git checkout -b feature/my-feature develop`)
3. Commit using [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `refactor:`)
4. Push and open a Pull Request against `develop`

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
