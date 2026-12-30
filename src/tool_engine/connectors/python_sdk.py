"""Typed Python SDK facade generated from the same ``CapabilityManifest``."""

from __future__ import annotations

from tool_engine.connectors.base import (
    ConnectorRuntime,
    ConnectorSkillResponse,
    ReleaseLeaseResponse,
)
from tool_engine.contracts import CapabilityManifest, ExportedSkillSpec


class SkillSdkClient:
    """In-process typed Python SDK generated from a single ``CapabilityManifest``."""

    def __init__(self, runtime: ConnectorRuntime) -> None:
        self._runtime = runtime
        self._skills: dict[str, ExportedSkillSpec] = {
            spec.name: spec for spec in runtime.list_skills()
        }

    @property
    def manifest(self) -> CapabilityManifest:
        """Return the underlying ``CapabilityManifest``."""
        return self._runtime.manifest

    @property
    def tool_names(self) -> frozenset[str]:
        """Return the immutable set of exported skill names."""
        return frozenset(self._skills)

    def list_skills(self) -> tuple[ExportedSkillSpec, ...]:
        """List all skills declared in the manifest."""
        return self._runtime.list_skills()

    def get_skill(self, name: str) -> ExportedSkillSpec | None:
        """Look up a single ``ExportedSkillSpec`` by name."""
        return self._skills.get(name)

    async def invoke(
        self,
        skill_name: str,
        payload: dict[str, object],
        *,
        lease_id: str | None = None,
        pin_lease: bool = False,
        timeout_s: float | None = None,
        correlation_id: str | None = None,
    ) -> ConnectorSkillResponse:
        """Invoke a manifest-declared skill and return a structured response envelope."""
        return await self._runtime.invoke(
            skill_name,
            payload,
            lease_id=lease_id,
            pin_lease=pin_lease,
            timeout_s=timeout_s,
            correlation_id=correlation_id,
            surface="sdk",
        )

    async def release_lease(self, lease_id: str, *, taint: bool = False) -> ReleaseLeaseResponse:
        """Release a pinned session lease acquired with ``pin_lease=True``."""
        return await self._runtime.release_lease(lease_id, taint=taint)


__all__ = ["SkillSdkClient"]
