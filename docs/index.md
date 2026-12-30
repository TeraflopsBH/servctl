# servctl Documentation

This directory contains the full documentation for servctl, organized by audience and purpose.

## For users

- **[User Guide](user-guide.md)** — comprehensive installation, command reference, and usage guide
- **[Support Matrix](release/support-matrix.md)** — supported platforms, backends, and operations
- **[Release Notes](release/)** — version-specific release notes

## For API consumers

- **[API Deployment Guide](api/deployment.md)** — how to deploy and use the servctl API
- **[OpenAPI Specification](api/openapi.yaml)** — API endpoints and schemas

## For developers

- **[Development Plan](development/plan.md)** — project roadmap and milestone tracking
- **[Change History](development/change-history.md)** — record of changes
- **[Reproducible Build](development/reproducible-build.md)** — build reproducibility documentation

## For architects and reviewers

- **[Architecture Contracts](architecture/)** — design contracts and adapter documentation
  - [CLI Contract](architecture/cli-contract.md)
  - [Operation Contract](architecture/operation-contract.md)
  - [State Contract](architecture/state-contract.md)
  - [Backend Contract](architecture/backend-contract.md)
  - [Configuration Contract](architecture/configuration-contract.md)
  - [Networkd Adapter](architecture/networkd-adapter.md)
  - [Hostname Adapter](architecture/hostname-adapter.md)
- **[ADRs](adr/)** — Architecture Decision Records (0001–0019)

## For security reviewers

- **[API Threat Model](security/m6-api-threat-model.md)** — M6 API security analysis
- **[Remote API Review](security/remote-api-review.md)** — remote/TLS security review

## Historical documents

- **[Architecture Blueprint v0.2](architecture/architecture.blueprint.v0.2.md)** — original architecture specification
- **[History](architecture/history/)** — earlier architecture documents
- **[M0 Review](development/m0-review.md)** and **[M0 Remediation](development/m0-remediation.md)** — initial contract review
- **[Owner Decisions](development/owner-decisions.md)** — decision log
- **[License Audit](development/license-audit.md)** — license compliance
