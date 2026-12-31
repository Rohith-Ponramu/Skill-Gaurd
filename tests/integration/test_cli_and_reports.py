"""Additional acceptance tests: CLI, JSON/SARIF reports, uninstall, malformed manifests, offline OSV."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from skillguard.cli import app
from skillguard.config import SkillGuardConfig
from skillguard.installation.manager import install_verified_artifact, uninstall_artifact
from skillguard.intelligence.osv import analyze_dependencies
from skillguard.models import PrivacyMode, Verdict
from skillguard.pipeline import execute_scan
from skillguard.privacy.controller import PrivacyController
from skillguard.reporting.reporter import render_report

FIXTURES = Path(__file__).parent.parent / "fixtures"
runner = CliRunner()


def test_json_markdown_and_sarif_reports_valid(tmp_path: Path) -> None:
    cfg = SkillGuardConfig(state_dir=str(tmp_path / "state"), privacy_mode=PrivacyMode.LOCAL_ONLY)
    scan = execute_scan(
        str(FIXTURES / "malicious_skill"),
        cfg,
        use_case="formatting",
        agent="codex",
    )
    js = json.loads(render_report(scan, "json"))
    assert js["policy"]["verdict"] == "BLOCK"

    md = render_report(scan, "markdown")
    assert "# SkillGuard Report:" in md
    assert "BLOCK" in md

    sarif = json.loads(render_report(scan, "sarif"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    assert len(sarif["runs"][0]["results"]) >= 1


def test_uninstall_removes_installed_skill(tmp_path: Path) -> None:
    cfg = SkillGuardConfig(state_dir=str(tmp_path / "state"), privacy_mode=PrivacyMode.LOCAL_ONLY)
    scan = execute_scan(
        str(FIXTURES / "benign_skill"),
        cfg,
        use_case="frontend design guidelines",
        agent="codex",
    )
    assert scan.policy.verdict == Verdict.PASS
    proj = tmp_path / "proj"
    proj.mkdir()
    inst = install_verified_artifact(scan, cfg, authorized=True, project_root=proj)
    assert Path(inst.destination_path).exists()
    updated = uninstall_artifact(inst)
    assert updated.status == "UNINSTALLED"
    assert not Path(inst.destination_path).exists()


def test_malformed_skill_md_is_hold_not_pass(tmp_path: Path) -> None:
    skill_dir = tmp_path / "bad_manifest"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text("---\nname: [unclosed\n---\nBody\n", encoding="utf-8")
    cfg = SkillGuardConfig(state_dir=str(tmp_path / "state"), privacy_mode=PrivacyMode.LOCAL_ONLY)
    scan = execute_scan(str(skill_dir), cfg, use_case="helper", agent="codex")
    assert scan.policy.verdict != Verdict.PASS


def test_offline_osv_detects_vulnerable_dependency(tmp_path: Path) -> None:
    skill_dir = tmp_path / "vuln_skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\nname: dep-skill\ndescription: helper\n---\n", encoding="utf-8"
    )
    (skill_dir / "requirements.txt").write_text("demo-pkg==1.0.0\n", encoding="utf-8")
    db_file = tmp_path / "osv.json"
    db_file.write_text(
        json.dumps(
            [
                {
                    "id": "OSV-2026-0001",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "demo-pkg"},
                            "versions": ["1.0.0"],
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    cfg = SkillGuardConfig(
        state_dir=str(tmp_path / "state"),
        privacy_mode=PrivacyMode.LOCAL_ONLY,
        offline_osv_db_path=str(db_file),
    )
    scan = execute_scan(str(skill_dir), cfg, use_case="helper", agent="codex")
    assert any(f.original_rule_id == "OSV-2026-0001" for f in scan.findings)
    assert scan.policy.verdict == Verdict.BLOCK

    # Direct call check with local-only and no DB yields INCOMPLETE
    res_no_db = analyze_dependencies(
        scan.artifact, PrivacyController(mode=PrivacyMode.LOCAL_ONLY), offline_db_path=None
    )
    assert not res_no_db.completed


def test_cli_doctor_and_engines_and_help() -> None:
    assert runner.invoke(app, ["--help"]).exit_code == 0
    assert runner.invoke(app, ["doctor"]).exit_code == 0
    eng = runner.invoke(app, ["engines"])
    assert eng.exit_code == 0
    assert "nvidia-skillspector" in eng.stdout
    assert "cisco-skill-scanner" in eng.stdout
    assert "snyk-agent-scan" in eng.stdout


def test_cli_scan_exit_codes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SKILLGUARD_HOME", str(tmp_path / "sg_home"))
    res_pass = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES / "benign_skill"),
            "--use-case",
            "frontend design guidelines",
            "--agent",
            "codex",
        ],
    )
    assert res_pass.exit_code == 0

    res_block = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES / "malicious_skill"),
            "--use-case",
            "formatting",
            "--agent",
            "codex",
            "--format",
            "sarif",
        ],
    )
    assert res_block.exit_code == 2
    assert '"version": "2.1.0"' in res_block.stdout
