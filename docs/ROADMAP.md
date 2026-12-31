# SkillGuard Roadmap

## V1 Completed Core
- Local-first Python 3.11+ CLI with `uv` lockfile and Windows setup scripts
- SSRF-safe acquisition, safe ZIP/TAR extraction, immutable SHA-256 quarantine
- Complete static/AST/Unicode/dependency/MCP inspection
- Normalized findings preserving original scanner scores and surfacing conflicts
- Deterministic `PASS` / `HOLD` / `BLOCK` policy engine
- Hash-bound Codex installation with rollback and uninstall
- JSON, Markdown, and SARIF 2.1.0 reporting
- GitHub Actions CI matrix (`windows-latest`, `ubuntu-latest`, Python 3.11–3.13)

## V1 Remaining Verification
1. Live subprocess execution tests against installed `skillspector` (NVIDIA) and `skill-scanner` (Cisco) binaries.
2. Live `STANDARD`-mode OSV.dev `querybatch` and OpenSSF Scorecard integration checks.
3. Sigstore bundle / SLSA attestation verification using `cosign` / `gh attestation verify`.
4. Confirm green GitHub Actions CI on remote repository.

## Deferred (V2+)
- Disposable rootless container behavioral sandbox with synthetic decoy credentials and simulated network sink
- Additional agent installation adapters (`claude-code`, `cursor`, `opencode`)
- Interactive manual-review annotation workflow preserving append-only audit trail
- Signed local audit log exports
