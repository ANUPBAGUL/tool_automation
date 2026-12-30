"""Content-addressed immutable local skill registry with canary-gated promotion."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from tool_engine.contracts import ErrorCode, Sha256Hex, SkillArtifact, SkillResult

_SAFE_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_MAX_REGISTRY_FILE_BYTES = 2 * 1024 * 1024


class ActivePointer(BaseModel):
    """Atomic active-version pointer with one-step rollback history."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    active_sha256: Sha256Hex
    previous_sha256: Sha256Hex | None = None
    updated_at: datetime


def _validate_segment(value: str, label: str) -> str:
    if not _SAFE_SEGMENT_RE.fullmatch(value) or value.upper() in _WINDOWS_RESERVED:
        raise ValueError(f"Unsafe {label} segment: '{value}'")
    return value


def _skill_dir(registry_root: Path, app_id: str, skill_id: str) -> Path:
    _validate_segment(app_id, "app_id")
    _validate_segment(skill_id, "skill_id")
    root_resolved = registry_root.resolve()
    target = (root_resolved / app_id / skill_id).resolve()
    if not target.is_relative_to(root_resolved):
        raise ValueError("Skill path escapes registry_root")
    return target


def _version_dir(registry_root: Path, app_id: str, skill_id: str, code_sha256: str) -> Path:
    if not _SHA256_RE.fullmatch(code_sha256):
        raise ValueError(f"Invalid SHA-256 hash: '{code_sha256}'")
    base = _skill_dir(registry_root, app_id, skill_id)
    target = (base / code_sha256).resolve()
    if target.parent != base:
        raise ValueError("Version path escapes skill directory")
    return target


def _safe_regular_bytes(path: Path, expected_parent: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Registry path is not a regular non-symlink file: '{path}'")
    resolved = path.resolve()
    if resolved.parent != expected_parent.resolve():
        raise ValueError(f"Registry file escapes expected directory: '{path}'")
    size = resolved.stat().st_size
    if size > _MAX_REGISTRY_FILE_BYTES:
        raise ValueError(f"Registry file exceeds byte cap ({size} > {_MAX_REGISTRY_FILE_BYTES})")
    return resolved.read_bytes()


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        for attempt in range(3):
            try:
                os.replace(tmp_path, target)
                break
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.05)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _verify_bundle(
    ver_dir: Path,
    *,
    expected_skill_id: str,
    expected_sha256: str,
    require_verified: bool = True,
) -> SkillResult[tuple[SkillArtifact, Path]]:
    artifact_path = ver_dir / "artifact.json"
    skill_path = ver_dir / "skill.py"
    try:
        artifact_bytes = _safe_regular_bytes(artifact_path, ver_dir)
        skill_bytes = _safe_regular_bytes(skill_path, ver_dir)
    except (OSError, ValueError) as exc:
        return SkillResult[tuple[SkillArtifact, Path]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=str(exc),
        )

    actual_sha = hashlib.sha256(skill_bytes).hexdigest()
    if actual_sha != expected_sha256:
        return SkillResult[tuple[SkillArtifact, Path]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="Skill bundle SHA-256 verification failed",
        )

    try:
        artifact = SkillArtifact.model_validate_json(artifact_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValidationError, ValueError) as exc:
        return SkillResult[tuple[SkillArtifact, Path]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Corrupt artifact.json: {exc}",
        )

    if artifact.skill_id != expected_skill_id:
        return SkillResult[tuple[SkillArtifact, Path]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"artifact.skill_id '{artifact.skill_id}' != '{expected_skill_id}'",
        )
    if artifact.code_sha256 != expected_sha256:
        return SkillResult[tuple[SkillArtifact, Path]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="artifact.code_sha256 does not match version directory hash",
        )
    if require_verified and (
        artifact.status != "VERIFIED" or not artifact.ast_verified or len(artifact.canary_cases) < 2
    ):
        return SkillResult[tuple[SkillArtifact, Path]](
            error_code=ErrorCode.CANARY_FAILED,
            message="Only VERIFIED, AST-checked skills with >=2 canaries may be promoted/active",
        )
    return SkillResult[tuple[SkillArtifact, Path]](
        error_code=ErrorCode.OK,
        data=(artifact, skill_path),
    )


def publish_skill(
    registry_root: Path,
    *,
    app_id: str,
    artifact: SkillArtifact,
    source: str,
) -> Path:
    """Write an immutable content-addressed skill bundle atomically as raw UTF-8 bytes."""
    source_bytes = source.encode("utf-8")
    actual_sha = hashlib.sha256(source_bytes).hexdigest()
    if actual_sha != artifact.code_sha256:
        raise ValueError(
            f"Source SHA-256 mismatch: expected {artifact.code_sha256}, computed {actual_sha}"
        )

    ver_dir = _version_dir(registry_root, app_id, artifact.skill_id, artifact.code_sha256)
    if ver_dir.exists():
        check = _verify_bundle(
            ver_dir,
            expected_skill_id=artifact.skill_id,
            expected_sha256=actual_sha,
            require_verified=False,
        )
        if check.error_code == ErrorCode.OK:
            return ver_dir
        raise ValueError(f"Immutable registry corruption detected at '{ver_dir}': {check.message}")

    skill_base = _skill_dir(registry_root, app_id, artifact.skill_id)
    skill_base.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(dir=skill_base, prefix=f".stage_{actual_sha[:8]}_"))
    try:
        _atomic_write_bytes(stage_dir / "skill.py", source_bytes)
        _atomic_write_bytes(
            stage_dir / "artifact.json", artifact.model_dump_json(indent=2).encode("utf-8")
        )
        os.replace(stage_dir, ver_dir)
    except BaseException:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise
    return ver_dir


def _load_pointer(skill_base: Path) -> ActivePointer | None:
    pointer_path = skill_base / "active.json"
    if not pointer_path.exists():
        return None
    raw = _safe_regular_bytes(pointer_path, skill_base)
    return ActivePointer.model_validate_json(raw.decode("utf-8"))


def record_canary_verdict(
    registry_root: Path,
    *,
    app_id: str,
    artifact: SkillArtifact,
) -> SkillResult[SkillArtifact]:
    """Update ``artifact.json`` for a ``DRAFT`` bundle without modifying immutable ``skill.py``."""
    ver_dir = _version_dir(registry_root, app_id, artifact.skill_id, artifact.code_sha256)
    existing = _verify_bundle(
        ver_dir,
        expected_skill_id=artifact.skill_id,
        expected_sha256=artifact.code_sha256,
        require_verified=False,
    )
    if existing.error_code != ErrorCode.OK or existing.data is None:
        return SkillResult[SkillArtifact](
            error_code=existing.error_code,
            message=existing.message or "Skill bundle integrity check failed",
        )
    current_artifact, _ = existing.data
    if current_artifact.status != "DRAFT":
        return SkillResult[SkillArtifact](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=(
                f"Can only record canary verdict on DRAFT bundle (got {current_artifact.status})"
            ),
        )
    if artifact.status not in {"VERIFIED", "QUARANTINED"}:
        return SkillResult[SkillArtifact](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Canary verdict must be VERIFIED or QUARANTINED (got {artifact.status})",
        )
    _atomic_write_bytes(
        ver_dir / "artifact.json", artifact.model_dump_json(indent=2).encode("utf-8")
    )
    return SkillResult[SkillArtifact](error_code=ErrorCode.OK, data=artifact)


def promote_skill(
    registry_root: Path,
    *,
    app_id: str,
    skill_id: str,
    code_sha256: str,
) -> SkillResult[SkillArtifact]:
    """Atomically promote a ``VERIFIED`` skill bundle to ``active.json``."""
    ver_dir = _version_dir(registry_root, app_id, skill_id, code_sha256)
    verified = _verify_bundle(
        ver_dir,
        expected_skill_id=skill_id,
        expected_sha256=code_sha256,
        require_verified=True,
    )
    if verified.error_code != ErrorCode.OK or verified.data is None:
        return SkillResult[SkillArtifact](
            error_code=verified.error_code,
            message=verified.message or "Skill bundle verification failed",
        )
    artifact, _ = verified.data

    skill_base = _skill_dir(registry_root, app_id, skill_id)
    try:
        current = _load_pointer(skill_base)
    except (OSError, ValueError, ValidationError) as exc:
        return SkillResult[SkillArtifact](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Corrupt active.json pointer: {exc}",
        )
    previous_sha = (
        current.active_sha256
        if current is not None and current.active_sha256 != code_sha256
        else (current.previous_sha256 if current is not None else None)
    )
    pointer = ActivePointer(
        active_sha256=code_sha256,
        previous_sha256=previous_sha,
        updated_at=datetime.now(tz=UTC),
    )
    _atomic_write_bytes(
        skill_base / "active.json", pointer.model_dump_json(indent=2).encode("utf-8")
    )
    return SkillResult[SkillArtifact](error_code=ErrorCode.OK, data=artifact)


def rollback_skill(
    registry_root: Path,
    *,
    app_id: str,
    skill_id: str,
) -> SkillResult[SkillArtifact]:
    """Atomically roll ``active.json`` back to a verified ``previous_sha256``."""
    skill_base = _skill_dir(registry_root, app_id, skill_id)
    try:
        current = _load_pointer(skill_base)
    except (OSError, ValueError, ValidationError) as exc:
        return SkillResult[SkillArtifact](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Corrupt active.json pointer: {exc}",
        )
    if current is None or current.previous_sha256 is None:
        return SkillResult[SkillArtifact](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="No previous verified version available for rollback",
        )

    prev_dir = _version_dir(registry_root, app_id, skill_id, current.previous_sha256)
    verified = _verify_bundle(
        prev_dir,
        expected_skill_id=skill_id,
        expected_sha256=current.previous_sha256,
        require_verified=True,
    )
    if verified.error_code != ErrorCode.OK or verified.data is None:
        return SkillResult[SkillArtifact](
            error_code=verified.error_code,
            message=verified.message or "Previous bundle failed integrity check",
        )
    artifact, _ = verified.data
    pointer = ActivePointer(
        active_sha256=current.previous_sha256,
        previous_sha256=current.active_sha256,
        updated_at=datetime.now(tz=UTC),
    )
    _atomic_write_bytes(
        skill_base / "active.json", pointer.model_dump_json(indent=2).encode("utf-8")
    )
    return SkillResult[SkillArtifact](error_code=ErrorCode.OK, data=artifact)


def load_active_skill(
    registry_root: Path,
    *,
    app_id: str,
    skill_id: str,
) -> tuple[SkillArtifact, Path] | None:
    """Return the verified active ``(SkillArtifact, skill.py path)`` if promoted and intact."""
    skill_base = _skill_dir(registry_root, app_id, skill_id)
    try:
        pointer = _load_pointer(skill_base)
    except (OSError, ValueError, ValidationError):
        return None
    if pointer is None:
        return None
    ver_dir = _version_dir(registry_root, app_id, skill_id, pointer.active_sha256)
    verified = _verify_bundle(
        ver_dir,
        expected_skill_id=skill_id,
        expected_sha256=pointer.active_sha256,
        require_verified=True,
    )
    if verified.error_code != ErrorCode.OK or verified.data is None:
        return None
    return verified.data
