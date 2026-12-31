"""Privacy mode enforcement and data-egress audit logging."""

from __future__ import annotations

from collections.abc import Callable

from skillguard.models import EgressEvent, PrivacyMode


class EgressBlockedError(PermissionError):
    """Raised when an outbound request is blocked by the privacy controller."""


class PrivacyController:
    """Enforces LOCAL-ONLY vs STANDARD privacy rules and logs every request."""

    def __init__(
        self,
        mode: PrivacyMode = PrivacyMode.LOCAL_ONLY,
        *,
        consent_callback: Callable[[str, str, str, str], bool] | None = None,
    ) -> None:
        self.mode = mode
        self._consent_callback = consent_callback
        self.events: list[EgressEvent] = []

    def check_egress(
        self,
        *,
        destination: str,
        data_class: str,
        purpose: str,
        contains_skill_content: bool = False,
        privacy_implications: str = "",
    ) -> bool:
        """Evaluate and record whether an outbound request is permitted."""
        if self.mode == PrivacyMode.LOCAL_ONLY:
            event = EgressEvent(
                privacy_mode=self.mode,
                destination=destination,
                data_class=data_class,
                purpose=purpose,
                allowed=False,
                reason="Blocked by LOCAL-ONLY privacy mode.",
            )
            self.events.append(event)
            return False

        if contains_skill_content:
            if self._consent_callback is None:
                event = EgressEvent(
                    privacy_mode=self.mode,
                    destination=destination,
                    data_class=data_class,
                    purpose=purpose,
                    allowed=False,
                    reason="External skill-content upload denied: no explicit consent mechanism.",
                )
                self.events.append(event)
                return False

            approved = self._consent_callback(
                destination,
                data_class,
                purpose,
                privacy_implications
                or "Skill contents will leave your local machine and be processed externally.",
            )
            event = EgressEvent(
                privacy_mode=self.mode,
                destination=destination,
                data_class=data_class,
                purpose=purpose,
                allowed=bool(approved),
                reason="Explicit user consent granted."
                if approved
                else "Explicit user consent declined.",
            )
            self.events.append(event)
            return bool(approved)

        # Metadata-only request permitted in STANDARD mode.
        event = EgressEvent(
            privacy_mode=self.mode,
            destination=destination,
            data_class=data_class,
            purpose=purpose,
            allowed=True,
            reason="Metadata-only request allowed in STANDARD mode.",
        )
        self.events.append(event)
        return True

    def require_egress(
        self,
        *,
        destination: str,
        data_class: str,
        purpose: str,
        contains_skill_content: bool = False,
        privacy_implications: str = "",
    ) -> None:
        """Raise ``EgressBlockedError`` if the outbound request is not allowed."""
        allowed = self.check_egress(
            destination=destination,
            data_class=data_class,
            purpose=purpose,
            contains_skill_content=contains_skill_content,
            privacy_implications=privacy_implications,
        )
        if not allowed:
            raise EgressBlockedError(
                f"Egress to {destination} blocked in {self.mode.value} mode ({data_class})."
            )
