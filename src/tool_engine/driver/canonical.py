"""Pure structural URL/DOM canonicalization and 3-class action safety classification."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import unicodedata
from collections.abc import Sequence
from urllib.parse import unquote, urlsplit

from tool_engine.contracts import ActionClass

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_OBJECT_ID_RE = re.compile(r"^[0-9a-f]{24,}$", re.IGNORECASE)
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_NUMERIC_ID_RE = re.compile(r"^\d+$")
_SINGLE_OR_DOT_TICKER_RE = re.compile(r"^[A-Z](?:\.[A-Z])?$")
_TICKER_RE = re.compile(r"^[A-Z][A-Z0-9_.-]{1,19}$")
_VERSION_RE = re.compile(r"^v\d+$", re.IGNORECASE)
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")

_STATIC_UPPER_TOKENS = frozenset(
    {
        "API",
        "ADMIN",
        "AUTH",
        "CSV",
        "DOCS",
        "EN",
        "FAQ",
        "HOME",
        "HTML",
        "JSON",
        "LOGIN",
        "LOGOUT",
        "PDF",
        "US",
    }
)

_SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

_DANGEROUS_ACTION_RE = re.compile(
    r"\b("
    r"delete|deleting|remove|removing|destroy|erase|purge|wipe|deactivate|revoke|"
    r"terminate|unsubscribe|discard|submit|pay|payment|purchase|buy|sell|"
    r"upgrade|downgrade|logout|log\s+out|logoff|log\s+off|signout|sign\s+out|"
    r"signoff|sign\s+off|login|log\s+in|signin|sign\s+in|checkout|billing|"
    r"transfer|withdraw|deposit|refund|cancel\s+account|cancel\s+order|"
    r"cancel\s+subscription|place\s+order|confirm\s+order|change\s+password|"
    r"reset\s+password|empty\s+cart|delete\s+all|clear\s+all"
    r")\b",
    re.IGNORECASE,
)

_REVERSIBLE_ROLES = frozenset(
    {
        "button",
        "tab",
        "combobox",
        "checkbox",
        "radio",
        "switch",
        "searchbox",
        "textbox",
        "menuitem",
        "option",
    }
)


def _is_dynamic_segment(segment: str) -> bool:
    if not segment:
        return False
    if _VERSION_RE.fullmatch(segment):
        return False
    if (
        _UUID_RE.fullmatch(segment)
        or _HEX_OBJECT_ID_RE.fullmatch(segment)
        or _JWT_RE.fullmatch(segment)
        or _EMAIL_RE.fullmatch(segment)
        or _NUMERIC_ID_RE.fullmatch(segment)
    ):
        return True
    if segment.upper() in _STATIC_UPPER_TOKENS:
        return False
    if _SINGLE_OR_DOT_TICKER_RE.fullmatch(segment):
        return True
    return bool(_TICKER_RE.fullmatch(segment))


def canonicalize_route(url: str) -> str:
    """Normalize a URL path into a structural route template.

    Examples:
        - ``http://127.0.0.1:8000/company/TCS/?mode=consolidated`` -> ``/company/{param_1}/``
        - ``https://example.com/api/company/INFY/ratios`` -> ``/api/company/{param_1}/ratios``
        - ``https://example.com/orders/12345`` -> ``/orders/{param_1}``
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "/{invalid}"

    raw_path = unquote(parsed.path or "/")
    trailing_slash = raw_path.endswith("/") and raw_path != "/"
    normalized_path = posixpath.normpath(raw_path)
    if not normalized_path.startswith("/"):
        normalized_path = "/" + normalized_path

    parts: list[str] = []
    for raw_seg in normalized_path.split("/"):
        # Strip matrix parameters (e.g., /users;jsessionid=SECRET/profile).
        seg = raw_seg.split(";", 1)[0]
        if seg:
            parts.append(seg)

    param_index = 0
    normalized: list[str] = []
    for seg in parts:
        if _is_dynamic_segment(seg):
            param_index += 1
            normalized.append(f"{{param_{param_index}}}")
        else:
            normalized.append(seg.lower())

    if not normalized:
        return "/"
    joined = "/" + "/".join(normalized)
    return f"{joined}/" if trailing_slash else joined


def compute_structural_hash(skeleton_nodes: Sequence[tuple[str, str]]) -> str:
    """Hash a DOM/A11y structural skeleton (tags/roles + stable identifiers only).

    Volatile text values (numbers, prices, timestamps, row content) must be
    excluded before calling this function so equivalent entity pages share one hash.
    """
    canonical_pairs = [
        [tag.strip().lower(), marker.strip().lower()] for tag, marker in skeleton_nodes
    ]
    payload = json.dumps(canonical_pairs, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _normalize_action_label(label: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", label))
    # Split camelCase and treat underscores/hyphens as word separators so \b matches reliably.
    split_camel = _CAMEL_BOUNDARY_RE.sub(r"\1 \2", cleaned)
    return re.sub(r"[_\-/]+", " ", split_camel)


def classify_action(
    label: str,
    *,
    method: str = "GET",
    role: str = "",
    element_type: str = "",
) -> ActionClass:
    """Classify an action under the 3-class safety policy (fails closed on unknown methods)."""
    upper_method = method.strip().upper()
    if upper_method and upper_method not in _SAFE_HTTP_METHODS:
        return ActionClass.PERSISTENT_SIDE_EFFECT
    if element_type.strip().lower() == "submit":
        return ActionClass.PERSISTENT_SIDE_EFFECT
    if _DANGEROUS_ACTION_RE.search(_normalize_action_label(label)):
        return ActionClass.PERSISTENT_SIDE_EFFECT
    if role.strip().lower() in _REVERSIBLE_ROLES:
        return ActionClass.REVERSIBLE_UI
    return ActionClass.READ
