"""Static AST lint gate for generated and self-healed Python skill modules.

IMPORTANT (plan.md Decision #6): Python AST validation is a fast static lint
layer to catch banned imports, re-exported stdlib escapes, unsafe calls, bare
exception swallows, top-level execution, and missing annotations. It is NOT a
standalone security sandbox; execute skills inside ``sandbox.py`` (and Docker
in production).
"""

from __future__ import annotations

import ast
import hashlib

from pydantic import BaseModel, ConfigDict

from tool_engine.contracts import ExecutionTier

# Explicit symbol-level allowlist prevents re-export escapes (e.g. typing.sys, security.socket).
_COMMON_ALLOWED_FROM_IMPORTS: dict[str, frozenset[str]] = {
    "__future__": frozenset({"annotations"}),
    "collections.abc": frozenset({"Mapping"}),
    "datetime": frozenset({"UTC", "datetime"}),
    "httpx": frozenset({"AsyncClient", "HTTPError", "TimeoutException"}),
    "json": frozenset({"loads"}),
    "math": frozenset({"isfinite"}),
    "pydantic": frozenset({"BaseModel", "ConfigDict", "ValidationError"}),
    "urllib.parse": frozenset({"quote", "urlsplit"}),
    "tool_engine.contracts": frozenset({"ErrorCode", "Provenance", "SkillResult"}),
    "tool_engine.security": frozenset(
        {
            "UrlPolicy",
            "redact_url",
            "validate_outbound_url_async",
            "validate_redirect_hop_async",
        }
    ),
}
_TIER1_EXTRA_FROM_IMPORTS: dict[str, frozenset[str]] = {
    "playwright.async_api": frozenset({"Error", "FrameLocator", "Locator", "Page", "TimeoutError"}),
}

_BANNED_NAMES = frozenset(
    {
        "__import__",
        "breakpoint",
        "compile",
        "delattr",
        "eval",
        "exec",
        "getattr",
        "globals",
        "input",
        "locals",
        "memoryview",
        "open",
        "setattr",
        "vars",
    }
)

_BANNED_ATTR_NAMES = frozenset({"wait_for_timeout", "system", "popen", "format_map"})
_ALLOWED_TOP_CALL_NAMES = frozenset({"UrlPolicy"})


class AstValidationReport(BaseModel):
    """Result of running the static AST lint gate on a Python skill source."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    ok: bool
    code_sha256: str
    violations: tuple[str, ...] = ()
    entry_function: str | None = None


def _is_silent_except_handler(handler: ast.ExceptHandler) -> bool:
    for stmt in handler.body:
        if isinstance(stmt, (ast.Pass, ast.Continue)):
            continue
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value is Ellipsis
        ):
            continue
        if isinstance(stmt, ast.Return) and (
            stmt.value is None
            or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None)
        ):
            continue
        return False
    return True


def _is_safe_top_level_stmt(stmt: ast.stmt, expected_func: str) -> bool:
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return isinstance(stmt.value.value, str)
    if isinstance(stmt, ast.ImportFrom):
        return True
    if isinstance(stmt, ast.ClassDef):
        return not stmt.decorator_list
    if isinstance(stmt, ast.AsyncFunctionDef):
        return stmt.name == expected_func and not stmt.decorator_list
    if isinstance(stmt, ast.Assign):
        if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
            return False
        if stmt.targets[0].id == expected_func:
            return False
        if isinstance(stmt.value, ast.Constant):
            return True
        if isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name):
            return stmt.value.func.id in _ALLOWED_TOP_CALL_NAMES
    return False


def validate_skill_source(
    source: str,
    *,
    tier: ExecutionTier,
    expected_func: str,
) -> AstValidationReport:
    """Validate generated skill Python source against static AST safety rules."""
    code_sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()
    violations: list[str] = []

    if tier not in {0, 1}:
        return AstValidationReport(
            ok=False,
            code_sha256=code_sha256,
            violations=(f"Compiled skills only allow tier 0 or 1, got {tier}",),
        )

    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return AstValidationReport(
            ok=False,
            code_sha256=code_sha256,
            violations=(f"SyntaxError at line {exc.lineno}: {exc.msg}",),
        )

    allowed_from: dict[str, frozenset[str]] = dict(_COMMON_ALLOWED_FROM_IMPORTS)
    if tier == 1:
        allowed_from.update(_TIER1_EXTRA_FROM_IMPORTS)

    top_entry_nodes: list[ast.AsyncFunctionDef] = []
    for stmt in tree.body:
        if isinstance(stmt, ast.AsyncFunctionDef) and stmt.name == expected_func:
            top_entry_nodes.append(stmt)
        if not _is_safe_top_level_stmt(stmt, expected_func):
            violations.append(
                f"Disallowed top-level statement '{type(stmt).__name__}' at line {stmt.lineno}"
            )

    if len(top_entry_nodes) != 1:
        violations.append(
            f"Expected exactly 1 top-level async entry function '{expected_func}', "
            f"found {len(top_entry_nodes)}"
        )
    else:
        entry = top_entry_nodes[0]
        if entry.decorator_list:
            violations.append(f"Entry function '{expected_func}' must not be decorated")
        if entry.returns is None:
            violations.append(f"Entry function '{expected_func}' missing return annotation")
        all_args = (
            list(entry.args.posonlyargs) + list(entry.args.args) + list(entry.args.kwonlyargs)
        )
        if entry.args.vararg is not None:
            all_args.append(entry.args.vararg)
        if entry.args.kwarg is not None:
            all_args.append(entry.args.kwarg)
        for arg in all_args:
            if arg.annotation is None:
                violations.append(
                    f"Entry function '{expected_func}' param '{arg.arg}' missing annotation"
                )

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                violations.append(
                    f"Bare import '{alias.name}' forbidden (use allowlisted 'from ... import') "
                    f"at line {node.lineno}"
                )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            allowed_syms = allowed_from.get(mod)
            if node.level != 0 or allowed_syms is None:
                violations.append(f"Disallowed import from '{mod}' at line {node.lineno}")
            else:
                for alias in node.names:
                    if alias.name == "*" or alias.name not in allowed_syms:
                        violations.append(
                            f"Disallowed symbol '{alias.name}' from '{mod}' at line {node.lineno}"
                        )
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            violations.append(f"Forbidden scope statement at line {node.lineno}")
        elif isinstance(node, ast.Name) and node.id in _BANNED_NAMES:
            violations.append(f"Forbidden builtin name '{node.id}' at line {node.lineno}")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr.endswith("__"):
                violations.append(f"Forbidden dunder attribute '{node.attr}' at line {node.lineno}")
            elif node.attr in _BANNED_ATTR_NAMES:
                violations.append(f"Forbidden attribute '{node.attr}' at line {node.lineno}")
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                violations.append(f"Bare except handler forbidden at line {node.lineno}")
            elif isinstance(node.type, ast.Name) and node.type.id == "BaseException":
                violations.append(f"Catching BaseException forbidden at line {node.lineno}")
            elif _is_silent_except_handler(node):
                violations.append(f"Silent exception swallow forbidden at line {node.lineno}")

    return AstValidationReport(
        ok=not violations,
        code_sha256=code_sha256,
        violations=tuple(violations),
        entry_function=expected_func if len(top_entry_nodes) == 1 else None,
    )
