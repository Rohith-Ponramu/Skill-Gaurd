# Standards, Specifications, and External APIs

## 1. Agent Skills Specification (`https://agentskills.io/`) & OpenAI Codex (`https://platform.openai.com/docs/`)

- **Skill Packaging**: A skill is a directory named after the skill identifier containing a required `SKILL.md` file with YAML frontmatter (`name`, `description`) and Markdown instructions, plus optional `scripts/`, `references/`, and `assets/`.
- **Codex Discovery Paths**:
  - Project scope: `.agents/skills/<skill-name>/` (legacy alternative: `.codex/skills/<skill-name>/`).
  - User/global scope: `~/.agents/skills/<skill-name>/` (legacy alternative: `~/.codex/skills/<skill-name>/`).
- **SkillGuard Default**: The Codex adapter (`skillguard/installation/codex.py`) installs to `.agents/skills/<name>/` (project) and `~/.agents/skills/<name>/` (user), and can optionally detect legacy `.codex/skills/` paths.

## 2. OSV.dev (`https://osv.dev/`)

- **Batch Endpoint**: `POST https://api.osv.dev/v1/querybatch` accepts `{ "queries": [ { "package": { "name": "...", "ecosystem": "PyPI" }, "version": "..." } ] }` and returns vulnerability IDs and `modified` timestamps.
- **Local-Only Mode**: SkillGuard supports loading offline OSV JSON snapshot files when configured, reporting database age and coverage gaps if unavailable.
- **Privacy**: Only package names, ecosystems, and versions are queried in `STANDARD` mode—never skill source code.

## 3. OpenSSF Scorecard (`https://scorecard.dev/`)

- **Endpoint**: `GET https://api.securityscorecards.dev/projects/{platform}/{org}/{repo}` returns overall score (0–10) and individual security check scores.
- **Interpretation**: Repository posture is distinct from code security. A high Scorecard score NEVER overrides a confirmed malicious finding or skips code inspection.

## 4. Sigstore (`https://docs.sigstore.dev/`) & SLSA (`https://slsa.dev/`)

- **Sigstore Bundles**: JSON envelopes containing signature, short-lived X.509 certificate / OIDC identity, and Rekor transparency log inclusion proof.
- **SLSA Provenance**: Verifiable build metadata linking an artifact digest to source repository, commit, builder identity, and build invocation.
- **SkillGuard Separation of Concerns**: Provenance verification explicitly separates:
  1. Publisher identity
  2. Artifact integrity (SHA-256 digest of quarantined snapshot)
  3. Build provenance (SLSA / Sigstore)
  4. Repository security posture (OpenSSF Scorecard)
  5. Actual code security (static, AST, scanner, behavioral)

## 5. OWASP References (`https://owasp.org/`)

SkillGuard's inspection rules and risk taxonomy align with:
- OWASP Top 10 for LLM Applications (prompt injection, sensitive info disclosure, supply chain vulnerabilities, excessive agency, insecure plugin/tool design).
- OWASP Top 10 for Agentic Applications (tool misuse, memory poisoning, privilege escalation, cascading hallucinations, rogue agents).
