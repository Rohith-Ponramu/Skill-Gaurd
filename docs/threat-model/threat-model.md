# SkillGuard Threat Model

| ID | Threat | Vector | Mitigation in SkillGuard |
| --- | --- | --- | --- |
| T1 | Malicious skill / Trojan script | Python, JS/TS, Shell, PowerShell, Batch payloads | Multi-engine scanning (local inspector + NVIDIA + Cisco adapters), bytecode inspection, policy BLOCK |
| T2 | Prompt injection / Hidden Unicode | `SKILL.md`, Markdown references, zero-width/bidi chars | Unicode control/bidi/zero-width scanner, prompt-injection heuristics, hidden instruction detection |
| T3 | Credential harvesting & exfiltration | Reading `~/.ssh`, `~/.aws`, `.env`, tokens + HTTP POST/curl | Local AST/regex rules, taint patterns, synthetic decoy creds in sandbox, network-off default |
| T4 | MCP tool poisoning & excessive agency | `mcp.json` / hook configs / unapproved agents | MCP & hook config inspection, never auto-starting MCP servers, compatibility evaluation |
| T5 | Supply-chain / vulnerable deps | Unpinned or vulnerable PyPI/npm/Go packages | Lockfile inspection, pinning checks, OSV.dev (online in STANDARD or offline DB), install-script checks |
| T6 | Archive attacks (Zip Slip / Zip Bomb / Symlink) | Crafted ZIP or TAR.GZ archives | Strict member path normalization, symlink/hardlink/device rejection, file count & compression ratio limits |
| T7 | SSRF during acquisition | Redirects or URLs pointing to loopback/RFC1918/link-local | DNS resolution + IP range validation on every redirect hop, HTTPS-only enforcement for remote URLs |
| T8 | Scanner bypass via score averaging or failure | One scanner crashes or returns clean while another flags HIGH | No score averaging; scanner failure/incomplete -> HOLD; positive HIGH/CRITICAL never cancelled |
| T9 | TOCTOU / tampered artifact on install | Modifying skill between scan and install | Immutable quarantine snapshot + pre-install and post-install SHA-256 verification |
| T10 | Secret leakage in logs/reports | Credentials in scanned files or env vars | Automatic secret redaction across logs, evidence, and reports; sanitized subprocess env |
| T11 | Data exfiltration by security tooling | Sending proprietary skill code to cloud scanners/LLMs | `LOCAL-ONLY` default mode, egress audit log, explicit consent gate for content uploads |
