# Changelog

## [0.1.1] - 2026-05-10

### Added
- Four additional detectors for high-frequency LLM/SaaS leak surfaces:
  - `OPENAI_KEY` — classic `sk-…` and project-scoped `sk-proj-…`.
  - `ANTHROPIC_KEY` — `sk-ant-api03-…` and `sk-ant-sid01-…`.
  - `TWILIO_AUTH_TOKEN` — `SK` + 32 hex chars.
  - `SENDGRID_KEY` — `SG.<22>.<43>` fixed-shape keys.

## [0.1.0] - 2026-05-09

### Added
- Built-in detectors: AWS access key, GitHub token (PAT/OAuth/server),
  Slack token, Stripe key (live/test), JWT, RSA/SSH private key markers,
  generic `api_key = "..."` assignments.
- Shannon-entropy filter for high-entropy string detection (≥ 32 chars,
  ≥ 4.5 bits/char by default).
- Per-finding line/column position so editors can jump straight to it.
- Bulk `scan_many` with rayon parallelism.
- abi3-py310 wheel: one wheel for CPython 3.10 through 3.13.
