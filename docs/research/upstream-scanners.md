# Upstream Repository Research Findings

> Research date: 2026-12-31  
> Status: Verified against public documentation, PyPI metadata, and repository search summaries. Direct source cloning is pending local Git availability in this environment.

## Summary Matrix

| Capability | NVIDIA SkillSpector (`NVIDIA/SkillSpector`) | Cisco Skill Scanner (`cisco-ai-defense/skill-scanner`) | Snyk Agent Scan (`snyk/agent-scan`) |
| --- | --- | --- | --- |
| **License** | Apache-2.0 | Apache-2.0 | Apache-2.0 |
| **Python Requirement** | Python 3.12 / 3.13 recommended (for prebuilt `yara-python` wheels) | Python 3.10+ | Python package (`snyk-agent-scan` via `uvx` / `pipx`) |
| **CLI Entrypoint** | `skillspector scan <path>` | `skill-scanner scan <path>` | `snyk-agent-scan scan` / `inspect` / `evo` |
| **Primary Local Mode** | `--no-llm` (deterministic static/AST/taint/YARA) | Default static/YARA-X/bytecode/pipeline/AST analyzers | Local discovery only; analysis sends metadata to Snyk cloud API |
| **Structured Output** | Terminal, JSON (`--format json`), Markdown, SARIF 2.1.0 | Summary, JSON, Markdown, Table, HTML, SARIF | Risk scores / issue codes (v0.5.x vs v0.6+) |
| **YARA Engine** | `yara-python` (`YR1`–`YR4` rules) | `yara-x` (Rust-based) | Cloud-side analysis |
| **Bytecode / Shell Pipeline** | Python AST + taint/dataflow | Bytecode (`.pyc`) + quote-aware shell pipeline analyzer | Not primary local engine |
| **MCP Analysis** | Yes | Yes (via static/behavioral/trigger rules) | Yes (`stdio` execution risk without isolation) |
| **Dependency / OSV** | Built-in OSV.dev client (`SC4`), offline snapshot support | Dependency analysis + optional VirusTotal/AI Defense | Not primary offline OSV engine |
| **Semantic / LLM Layer** | Optional LLM analysis (disabled via `--no-llm`) | Optional `--use-llm`, `--enable-meta` | Cloud-based Snyk analysis backend |
| **Policy / Decision Layer** | Risk score (0–100), `SAFE` / `CAUTION` / `DO_NOT_INSTALL`, completeness & omission tracking | `cel-go` / CEL typed fact model, shadow mode default (`rollout: shadow`), `--policy balanced` | Cloud verdict |
| **Windows Caveats** | `--output` path restriction on Windows (redirect stdout or write inside allowed path); `yara-python` wheel availability | `yara-x` Rust wheel availability; verify on Python 3.12 | Do NOT auto-run untrusted `stdio` MCP servers |
| **SkillGuard Integration** | **Subprocess adapter** (`scanners/nvidia.py`) | **Subprocess adapter** (`scanners/cisco.py`) | **Taxonomy reference only** (`intelligence/snyk_taxonomy.py`) |

---

## 1. NVIDIA SkillSpector (`https://github.com/NVIDIA/SkillSpector`)

- **Purpose**: Open-source security scanner for AI agent skills and MCP servers (Codex, Claude Code, OpenCode).
- **Installation**: `uv tool install --python 3.13 git+https://github.com/NVIDIA/skillspector.git` or `pipx install --python python3.13 skillspector`.
- **CLI Invocation**:
  - `skillspector scan <path> --no-llm --format json`
  - `skillspector scan <path> --no-llm --format sarif`
  - Supports `--fail-on-incomplete` to prevent incomplete scans from passing silently.
- **Privacy & Network Behavior**:
  - With `--no-llm`, avoids sending skill contents to external LLM providers.
  - OSV lookups (`osv_client.py`) perform outbound requests unless configured for offline snapshots.
- **Known Limitations**:
  - Direct `--output` file writing on Windows can fail due to secure-file path checks; SkillGuard captures `stdout` when running in subprocess mode.
  - Prebuilt `yara-python` wheels target Python 3.12/3.13.
  - Risk score (0–100) is preserved verbatim as `original_score` and never averaged with other scanners.

## 2. Cisco Skill Scanner (`https://github.com/cisco-ai-defense/skill-scanner`)

- **Purpose**: Multi-engine, two-phase security scanner for AI agent skills (Codex, Cursor, Claude Code).
- **Installation**: `pip install` / `uv` package (`skill-scanner`).
- **Core Dependencies**: `yara-x`, `protobuf`, `magika`, `pydantic`, optional `fastapi`/`textual`.
- **CLI Invocation**:
  - `skill-scanner scan <path> --format json --policy balanced`
  - Optional flags: `--use-behavioral`, `--use-trigger`, `--use-llm`, `--enable-meta`, `--use-virustotal`, `--use-aidefense`, `--lenient`, `--fail-on-findings`.
- **Privacy & Network Behavior**:
  - Deterministic engines run completely locally.
  - `--use-llm`, `--use-virustotal`, and `--use-aidefense` perform outbound network calls and MUST remain disabled in `LOCAL-ONLY` mode and require explicit consent in `STANDARD` mode.
- **CEL Decision Layer**:
  - Bundled CEL rules default to `rollout: shadow` mode. SkillGuard preserves CEL shadow-mode observations as metadata without letting contextual rules erase confirmed findings.
- **Known Limitations**:
  - `skill-scanner` is optional in the runtime environment; if not installed, SkillGuard reports `status=UNAVAILABLE` and never fabricates results.

## 3. Snyk Agent Scan (`https://github.com/snyk/agent-scan`)

- **Purpose**: Originally `mcp-scan` by Invariant Labs, rebranded to `snyk-agent-scan` by Snyk. Discovers local MCP configurations, harnesses, and `SKILL.md` files.
- **CLI Invocation**: `uvx snyk-agent-scan@latest` (`scan`, `inspect`, `evo`), flags `--no-skills`, `--dangerously-run-mcp-servers`.
- **Privacy & Security Implications**:
  - Sends tool names, structural outlines, and descriptions to Snyk's cloud backend during `scan`.
  - Scanning `stdio` MCP configs can execute untrusted command strings unless isolated.
- **Integration Decision**:
  - **NOT integrated as a local scanner** and **NOT invoked automatically**.
  - Used strictly as a research reference for SkillGuard's normalized risk taxonomy (`intelligence/snyk_taxonomy.py`).
  - No skill contents are ever transmitted to Snyk without an explicit separate consent mechanism.

## 4. Verification Note

Because `git` and `python` are not yet installed in this Windows host environment, direct source-tree inspection of upstream commits and live execution of `skillspector` / `skill-scanner` binaries cannot be completed until those runtimes are installed. SkillGuard explicitly represents un-installed scanners as `UNAVAILABLE` and refuses to mark incomplete scans as `PASS`.
