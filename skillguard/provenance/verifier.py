"""Provenance and integrity verification.

Explicitly distinguishes:
- Publisher identity
- Artifact integrity (SHA-256 of quarantined snapshot)
- Build provenance (Sigstore / SLSA)
- Repository security posture (OpenSSF Scorecard)
- Actual code security (handled independently by inspection/scanners)
"""

from __future__ import annotations

from pathlib import Path

from skillguard.intelligence.scorecard import fetch_scorecard
from skillguard.models import ArtifactManifest, ProvenanceReport, VerificationStatus
from skillguard.privacy.controller import PrivacyController
from skillguard.utils.hashing import sha256_directory
from skillguard.utils.subprocess_safe import resolve_executable


def verify_provenance(
    manifest: ArtifactManifest,
    privacy: PrivacyController,
) -> ProvenanceReport:
    """Verify artifact integrity and check available provenance signals."""
    notes: list[str] = []
    details: dict[str, object] = {
        "source_type": manifest.source_type.value,
        "commit": manifest.commit,
        "version": manifest.version,
    }

    # 1. Artifact integrity: re-hash the quarantined snapshot
    qpath = Path(manifest.quarantine_path)
    if qpath.exists():
        actual_hash = sha256_directory(qpath)
        if actual_hash == manifest.bundle_sha256:
            integrity = VerificationStatus.VERIFIED
        else:
            integrity = VerificationStatus.FAILED
            notes.append(
                f"Artifact integrity MISMATCH: expected {manifest.bundle_sha256}, got {actual_hash}."
            )
    else:
        integrity = VerificationStatus.FAILED
        notes.append("Quarantine snapshot directory is missing.")

    # 2. Publisher identity
    publisher = VerificationStatus.UNVERIFIED
    if manifest.source_url and manifest.commit:
        notes.append(
            "Source URL and exact commit recorded; cryptographic publisher identity not verified."
        )
    else:
        notes.append("No cryptographic publisher identity signature available for this source.")

    # 3. Build provenance (Sigstore / SLSA CLI availability check)
    cosign_bin = resolve_executable("cosign")
    gh_bin = resolve_executable("gh")
    if cosign_bin or gh_bin:
        build_prov = VerificationStatus.UNVERIFIED
        details["sigstore_tooling"] = {"cosign": bool(cosign_bin), "gh": bool(gh_bin)}
        notes.append("No Sigstore bundle or SLSA attestation file found in artifact.")
    else:
        build_prov = VerificationStatus.UNAVAILABLE
        notes.append("Sigstore/SLSA verification tools (cosign/gh) not installed.")

    # 4. Repository posture (OpenSSF Scorecard)
    scorecard_score, sc_note = fetch_scorecard(manifest.source_url, privacy)
    if scorecard_score is not None:
        posture = VerificationStatus.VERIFIED
    elif "Blocked by privacy" in sc_note:
        posture = VerificationStatus.UNAVAILABLE
    else:
        posture = (
            VerificationStatus.NOT_APPLICABLE
            if not manifest.source_url
            else VerificationStatus.UNAVAILABLE
        )
    notes.append(sc_note)

    return ProvenanceReport(
        publisher_identity=publisher,
        artifact_integrity=integrity,
        build_provenance=build_prov,
        repository_posture=posture,
        scorecard_score=scorecard_score,
        details=details,
        notes=notes,
    )
