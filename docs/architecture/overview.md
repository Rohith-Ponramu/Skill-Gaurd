# SkillGuard Architecture Overview

SkillGuard is a modular, local-first security verification and controlled installation CLI for AI-agent skills.

```mermaid
flowchart TD
    A["CLI (Typer)"] --> B["Source Acquisition & Quarantine"]
    B --> C["Package Inspection Engine"]
    B --> D["Provenance Verification"]
    B --> E["Dependency & Vuln Intelligence"]
    B --> F["NVIDIA SkillSpector Adapter"]
    B --> G["Cisco Skill Scanner Adapter"]
    B --> H["Isolated Behavioral Analysis"]
    C --> I["Use-Case Compatibility"]
    C --> J["Findings Normalization Engine"]
    D --> J
    E --> J
    F --> J
    G --> J
    H --> J
    I --> K["Independent Policy Engine"]
    J --> K
    K -->|"PASS / HOLD / BLOCK"| L["Reporting & SQLite History"]
    K -->|"PASS + Explicit Auth"| M["Installation Manager"]
    M --> N["Codex Adapter (.agents/skills)"]
    P["Privacy & Data-Egress Controller"] -.->|"Gates Outbound"| D
    P -.->|"Gates Outbound"| E
    P -.->|"Gates Outbound"| F
    P -.->|"Gates Outbound"| G
```

## Core Principles

1. **Deterministic Security Authority**: The CLI and policy engine—not an LLM—make PASS/HOLD/BLOCK decisions.
2. **Quarantine First**: Every source is canonicalized, SHA-256 hashed, and stored as an immutable snapshot before inspection.
3. **Never Execute Untrusted Code on Host**: Git hooks, package install scripts, MCP servers, and skill scripts are never executed during acquisition, inspection, or installation.
4. **Honest Coverage**: Uninspected files, unavailable scanners, failed analyzers, and unavailable sandbox backends are explicitly recorded as coverage gaps / `NOT_PERFORMED`.
5. **Exact Artifact Binding**: `skillguard install <scan-id>` verifies the SHA-256 digest of the quarantined snapshot before and after copying to the target agent directory.
