"""Isolated subprocess runner for executing compiled skills with failure containment.

IMPORTANT (plan.md Decision #6): Python AST validation is only a static lint
layer. This subprocess runner provides minimal-env, isolated-cwd, pinned
TEMP/TMP, stdout-spoof isolation, streaming byte caps, and process-tree kill
on timeout for local/dev execution. For untrusted third-party skills in
production, run this worker inside a locked-down Docker container with
read-only rootfs, memory caps, and allowlisted egress.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import IO

from tool_engine.contracts import ErrorCode, SkillResult

_MAX_OUTPUT_BYTES = 512 * 1024
_SAFE_FUNC_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_WORKER_SCRIPT = r"""
import asyncio
import importlib.util
import inspect
import json
import sys

def _main() -> None:
    real_stdout = sys.stdout
    payload = json.loads(sys.stdin.read())
    skill_path = payload["skill_path"]
    func_name = payload["func_name"]
    kwargs = payload["kwargs"]

    # Redirect skill prints to stderr so untrusted output cannot spoof the result envelope.
    sys.stdout = sys.stderr
    try:
        spec = importlib.util.spec_from_file_location("compiled_skill", skill_path)
        if spec is None or spec.loader is None:
            err = {"error_code": "INVALID_SCHEMA", "message": "Load failed"}
            real_stdout.write(json.dumps(err))
            return
        module = importlib.util.module_from_spec(spec)
        sys.modules["compiled_skill"] = module
        spec.loader.exec_module(module)
        func = getattr(module, func_name, None)
        if func is None or not inspect.iscoroutinefunction(func):
            err = {"error_code": "INVALID_SCHEMA", "message": f"Invalid async {func_name}"}
            real_stdout.write(json.dumps(err))
            return
        result = asyncio.run(func(**kwargs))
        real_stdout.write(result.model_dump_json())
    finally:
        real_stdout.flush()

if __name__ == "__main__":
    try:
        _main()
    except Exception as exc:
        sys.stdout.write(
            json.dumps({"error_code": "UI_DRIFT_DETECTED", "message": f"Worker error: {exc}"})
        )
        sys.stdout.flush()
"""


def _build_minimal_env(work_dir: str) -> dict[str, str]:
    """Pass only minimal OS runtime vars — pin TEMP/TMP to sandbox dir, strip host secrets."""
    env: dict[str, str] = {
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUTF8": "1",
        "TEMP": work_dir,
        "TMP": work_dir,
        "TMPDIR": work_dir,
    }
    for key in ("PATH", "SYSTEMROOT", "WINDIR"):
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    return env


def _kill_process_tree(pid: int) -> None:
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(pid)],
            capture_output=True,
            timeout=5.0,
            check=False,
        )
    else:
        with suppress(OSError):
            os.killpg(os.getpgid(pid), signal.SIGKILL)


def _stream_bounded(
    stream: IO[bytes] | None,
    dest: bytearray,
    overflow_flag: list[bool],
    limit: int,
) -> None:
    if stream is None:
        return
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if len(dest) + len(chunk) > limit:
                overflow_flag[0] = True
                break
            dest.extend(chunk)
    finally:
        stream.close()


def run_skill_in_sandbox(
    skill_path: Path,
    func_name: str,
    kwargs: Mapping[str, object],
    *,
    timeout_s: float = 15.0,
    expected_sha256: str | None = None,
) -> SkillResult[dict[str, object]]:
    """Run a compiled skill module in an isolated child process with bounded resources."""
    if not _SAFE_FUNC_RE.fullmatch(func_name):
        return SkillResult[dict[str, object]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Unsafe entry function name: '{func_name}'",
        )
    if skill_path.is_symlink() or not skill_path.is_file():
        return SkillResult[dict[str, object]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Skill path must be a regular non-symlink file: '{skill_path}'",
        )
    if not math.isfinite(timeout_s) or timeout_s <= 0.0 or timeout_s > 120.0:
        return SkillResult[dict[str, object]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="timeout_s must be finite and between 0 (exclusive) and 120 seconds",
        )
    if expected_sha256 is not None:
        if not _SHA256_RE.fullmatch(expected_sha256):
            return SkillResult[dict[str, object]](
                error_code=ErrorCode.INVALID_SCHEMA,
                message="Invalid expected_sha256 hash",
            )
        actual_sha = hashlib.sha256(skill_path.read_bytes()).hexdigest()
        if actual_sha != expected_sha256:
            return SkillResult[dict[str, object]](
                error_code=ErrorCode.INVALID_SCHEMA,
                message="Skill file SHA-256 mismatch before sandbox execution",
            )

    try:
        request_json = json.dumps(
            {
                "skill_path": str(skill_path.resolve()),
                "func_name": func_name,
                "kwargs": dict(kwargs),
            },
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        return SkillResult[dict[str, object]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Sandbox kwargs are not strict JSON-serializable: {exc}",
        )

    with tempfile.TemporaryDirectory(
        prefix="tool_engine_sandbox_", ignore_cleanup_errors=True
    ) as work_dir:
        cmd = [sys.executable, "-E", "-s", "-X", "utf8", "-c", _WORKER_SCRIPT]
        if sys.platform == "win32":
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=work_dir,
                env=_build_minimal_env(work_dir),
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            )
        else:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=work_dir,
                env=_build_minimal_env(work_dir),
                start_new_session=True,
            )
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        stdout_overflow = [False]
        stderr_overflow = [False]
        t_out = threading.Thread(
            target=_stream_bounded,
            args=(proc.stdout, stdout_buf, stdout_overflow, _MAX_OUTPUT_BYTES),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_stream_bounded,
            args=(proc.stderr, stderr_buf, stderr_overflow, _MAX_OUTPUT_BYTES),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        try:
            if proc.stdin is not None:
                proc.stdin.write(request_json.encode("utf-8"))
                proc.stdin.close()
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc.pid)
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            return SkillResult[dict[str, object]](
                error_code=ErrorCode.TIMEOUT,
                message=f"Sandbox worker exceeded timeout ({timeout_s}s)",
            )

        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        if stdout_overflow[0] or stderr_overflow[0]:
            _kill_process_tree(proc.pid)
            return SkillResult[dict[str, object]](
                error_code=ErrorCode.INVALID_SCHEMA,
                message="Sandbox worker output exceeded size limit",
            )

    raw_stdout = stdout_buf.decode("utf-8", errors="replace").strip()
    if not raw_stdout:
        stderr_snippet = stderr_buf.decode("utf-8", errors="replace").strip()[:300]
        return SkillResult[dict[str, object]](
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            message=f"Sandbox worker produced no output (exit={proc.returncode}): {stderr_snippet}",
        )

    try:
        return SkillResult[dict[str, object]].model_validate_json(raw_stdout)
    except ValueError as exc:
        return SkillResult[dict[str, object]](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Sandbox worker emitted invalid SkillResult JSON: {exc}",
        )
