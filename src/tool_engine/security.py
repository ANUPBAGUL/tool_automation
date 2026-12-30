"""SSRF/allowlist URL validation and single-source secret redaction helpers.

This leaf module depends only on the Python standard library, ``pydantic``, and
``tool_engine.contracts``. Safe to import from Layers 1-4.

Note: ``validate_outbound_url`` defaults to ``resolve_dns=False`` so callers on
an ``asyncio`` event loop do not trigger accidental blocking DNS lookups. Layer
1 HTTP/browser transports MUST pass ``resolve_dns=True`` (via
``asyncio.to_thread``) and ideally pin the validated IP to close DNS-rebinding
TOCTOU gaps.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from collections.abc import Mapping, Sequence
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from tool_engine.contracts import ErrorCode, NonEmptyStr, SkillResult

REDACTED_MARKER = "[REDACTED]"

_LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})

_SECRET_TERMS = (
    r"token|access[-_]?token|refresh[-_]?token|secret|auth|authorization|bearer|"
    r"api[-_]?key|access[-_]?key|private[-_]?key|aws[-_]?access[-_]?key[-_]?id|"
    r"key|password|passwd|pwd|passphrase|session|session[-_]?id|sid|cookie|"
    r"set[-_]?cookie|csrf|xsrf|jwt|sig|signature|credential|credentials"
)

_SENSITIVE_NAME_RE = re.compile(
    rf"(?:^|[-_.\[\]])(?:{_SECRET_TERMS})(?:$|[-_.\[\]])",
    re.IGNORECASE,
)

# Catches non-canonical numeric/octal/hex IPv4 literals (e.g., 2130706433, 0x7f000001, 127.1).
_NON_CANONICAL_IPV4_RE = re.compile(
    r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$",
    re.IGNORECASE,
)

_PATH_PARAM_RE = re.compile(r";([^/;&?#=]+)=([^/;&?#]*)")
_MAX_REDACT_NODES = 10_000
_MAX_REDACT_DEPTH = 64

type IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address


class UrlPolicy(BaseModel):
    """Strict outbound URL and redirect policy for a target scope."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    allowed_hosts: tuple[NonEmptyStr, ...] = Field(min_length=1)
    allow_subdomains: bool = False
    allow_http_localhost: bool = False
    max_redirects: int = Field(default=5, ge=0, le=10)
    allowed_schemes: tuple[NonEmptyStr, ...] = ("https",)

    @field_validator("allowed_hosts")
    @classmethod
    def _normalize_hosts(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        forbidden = ("://", "/", "*", "@", "\\", "?", "#", "%", "[", "]", ":")
        for host in hosts:
            cleaned = host.strip().lower().removesuffix(".")
            is_ipv6_literal = False
            try:
                ip_obj = ipaddress.ip_address(cleaned)
                is_ipv6_literal = isinstance(ip_obj, ipaddress.IPv6Address)
            except ValueError:
                is_ipv6_literal = False

            if not cleaned or cleaned.startswith(".") or cleaned.endswith("."):
                raise ValueError(f"invalid allowed host entry: '{host}'")
            if not is_ipv6_literal and any(tok in cleaned for tok in forbidden):
                raise ValueError(f"invalid allowed host entry: '{host}'")
            if is_ipv6_literal and "%" in cleaned:
                raise ValueError(f"IPv6 zone IDs are forbidden in allowed_hosts: '{host}'")
            normalized.append(cleaned)
        return tuple(normalized)

    @field_validator("allowed_schemes")
    @classmethod
    def _normalize_schemes(cls, schemes: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(s.strip().lower() for s in schemes)
        if any(s not in {"http", "https"} for s in cleaned):
            raise ValueError("allowed_schemes may only contain 'http' or 'https'")
        return cleaned


def _unwrap_ip(ip: IPAddr) -> IPAddr:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _parse_ip_literal(hostname: str) -> IPAddr | None:
    try:
        return _unwrap_ip(ipaddress.ip_address(hostname))
    except ValueError:
        return None


def _is_blocked_ip(ip: IPAddr, *, allow_loopback: bool) -> bool:
    addr = _unwrap_ip(ip)
    if allow_loopback and addr.is_loopback:
        return False
    # `not addr.is_global` catches CGNAT (100.64.0.0/10, incl. 100.100.100.200) too.
    return (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _has_forbidden_raw_chars(raw: str) -> bool:
    return "\\" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _is_host_allowed(hostname: str, policy: UrlPolicy) -> bool:
    for allowed in policy.allowed_hosts:
        if hostname == allowed:
            return True
        if policy.allow_subdomains and hostname.endswith(f".{allowed}"):
            return True
    return False


def _scope_violation(message: str) -> SkillResult[str]:
    return SkillResult[str](error_code=ErrorCode.SCOPE_VIOLATION, message=message)


def validate_outbound_url(
    url: str,
    policy: UrlPolicy,
    *,
    resolve_dns: bool = False,
) -> SkillResult[str]:
    """Validate an outbound URL against scheme, allowlist, and SSRF IP rules."""
    if not url or not url.strip():
        return _scope_violation("URL must not be empty or blank")
    if _has_forbidden_raw_chars(url):
        return _scope_violation("URL contains forbidden control characters or backslashes")

    stripped = url.strip()
    try:
        parsed = urlsplit(stripped)
        port = parsed.port
    except ValueError:
        return _scope_violation("URL could not be parsed or has an invalid port")

    if port == 0:
        return _scope_violation("URL port 0 is forbidden")

    scheme = parsed.scheme.lower()
    raw_host = parsed.hostname
    if not raw_host:
        return _scope_violation(f"URL is missing a valid host: '{redact_url(stripped)}'")

    if "%" in raw_host:
        return _scope_violation("URL host with zone ID or percent-encoding is forbidden")

    hostname = raw_host.lower().removesuffix(".")
    if not hostname or hostname.endswith(".") or hostname.startswith("."):
        return _scope_violation("URL host is malformed")

    if parsed.username is not None or parsed.password is not None:
        return _scope_violation("URLs with embedded credentials are forbidden")

    ip_literal = _parse_ip_literal(hostname)
    if ip_literal is None and _NON_CANONICAL_IPV4_RE.fullmatch(hostname):
        return _scope_violation(f"Non-canonical numeric IPv4 host '{hostname}' is forbidden")

    canonical_loopback = hostname in _LOOPBACK_HOSTNAMES or (
        ip_literal is not None and ip_literal.is_loopback
    )
    is_localhost_http = policy.allow_http_localhost and scheme == "http" and canonical_loopback
    if scheme not in policy.allowed_schemes and not is_localhost_http:
        return _scope_violation(f"Disallowed URL scheme '{scheme}'")

    if not _is_host_allowed(hostname, policy):
        return _scope_violation(f"Host '{hostname}' is outside domain allowlist")

    allow_loopback = policy.allow_http_localhost and canonical_loopback
    if ip_literal is not None:
        if _is_blocked_ip(ip_literal, allow_loopback=allow_loopback):
            return _scope_violation(f"IP address '{ip_literal}' is blocked by SSRF policy")
    elif resolve_dns:
        target_port = port if port is not None else (443 if scheme == "https" else 80)
        try:
            addr_infos = socket.getaddrinfo(hostname, target_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return SkillResult[str](
                error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
                message=f"DNS resolution failed for '{hostname}': {exc}",
            )
        if not addr_infos:
            return _scope_violation(f"Host '{hostname}' resolved to no IP addresses")
        for info in addr_infos:
            resolved_raw = str(info[4][0])
            resolved_ip = _parse_ip_literal(resolved_raw)
            if resolved_ip is None:
                return _scope_violation(f"Unparseable resolved IP for host '{hostname}'")
            if _is_blocked_ip(resolved_ip, allow_loopback=allow_loopback):
                return _scope_violation(f"Host '{hostname}' resolved to blocked IP '{resolved_ip}'")

    return SkillResult[str](error_code=ErrorCode.OK, data=stripped)


def validate_redirect_hop(
    current_url: str,
    location: str,
    policy: UrlPolicy,
    *,
    hop_index: int,
    resolve_dns: bool = False,
) -> SkillResult[str]:
    """Resolve and validate a single HTTP redirect hop under ``policy``."""
    if hop_index < 0:
        return _scope_violation("redirect hop_index must be >= 0")
    if hop_index >= policy.max_redirects:
        return _scope_violation(f"Redirect limit exceeded (max_redirects={policy.max_redirects})")
    if not location or not location.strip():
        return _scope_violation("Redirect Location header is empty")
    if _has_forbidden_raw_chars(location):
        return _scope_violation("Redirect Location contains forbidden control chars or backslashes")

    target_url = urljoin(current_url, location.strip())
    return validate_outbound_url(target_url, policy, resolve_dns=resolve_dns)


async def validate_outbound_url_async(
    url: str,
    policy: UrlPolicy,
    *,
    resolve_dns: bool = True,
) -> SkillResult[str]:
    """Non-blocking wrapper for ``validate_outbound_url`` safe on asyncio event loops."""
    return await asyncio.to_thread(validate_outbound_url, url, policy, resolve_dns=resolve_dns)


async def validate_redirect_hop_async(
    current_url: str,
    location: str,
    policy: UrlPolicy,
    *,
    hop_index: int,
    resolve_dns: bool = True,
) -> SkillResult[str]:
    """Non-blocking wrapper for ``validate_redirect_hop`` safe on asyncio event loops."""
    return await asyncio.to_thread(
        validate_redirect_hop,
        current_url,
        location,
        policy,
        hop_index=hop_index,
        resolve_dns=resolve_dns,
    )


def _is_sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_NAME_RE.search(name))


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive values replaced by ``[REDACTED]``."""
    redacted: dict[str, str] = {}
    for name, value in headers.items():
        redacted[name] = REDACTED_MARKER if _is_sensitive_name(name) else value
    return redacted


def _redact_path_params(path: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        param_name, param_value = match.group(1), match.group(2)
        if _is_sensitive_name(param_name):
            return f";{param_name}={REDACTED_MARKER}"
        return f";{param_name}={param_value}"

    return _PATH_PARAM_RE.sub(_replace, path)


def _redact_query_value(value: str, *, depth: int) -> str:
    if depth >= 3:
        return value
    lowered = value.lower()
    if lowered.startswith(("http://", "https://")):
        return _redact_url_inner(value, depth=depth + 1)
    if ";" in value:
        parts: list[str] = []
        for segment in value.split(";"):
            if "=" in segment:
                k, v = segment.split("=", 1)
                if _is_sensitive_name(k):
                    parts.append(f"{k}={REDACTED_MARKER}")
                    continue
                parts.append(f"{k}={_redact_query_value(v, depth=depth + 1)}")
            else:
                parts.append(segment)
        return ";".join(parts)
    return value


def _redact_url_inner(url: str, *, depth: int) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return REDACTED_MARKER

    netloc = parsed.netloc
    if "@" in netloc:
        host_part = netloc.rsplit("@", 1)[1]
        netloc = f"{REDACTED_MARKER}@{host_part}"

    path = _redact_path_params(parsed.path)
    if not parsed.query:
        return urlunsplit((parsed.scheme, netloc, path, "", ""))

    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    redacted_pairs = [
        (
            key,
            REDACTED_MARKER if _is_sensitive_name(key) else _redact_query_value(value, depth=depth),
        )
        for key, value in pairs
    ]
    return urlunsplit((parsed.scheme, netloc, path, urlencode(redacted_pairs, safe="[]"), ""))


def redact_url(url: str) -> str:
    """Strip URL credentials, fragments, and sensitive path/query parameter values."""
    return _redact_url_inner(url, depth=0)


def _redact_value(
    value: object,
    *,
    depth: int,
    max_depth: int,
    ancestors: set[int],
    budget: list[int],
) -> object:
    budget[0] -= 1
    if budget[0] < 0 or depth >= max_depth:
        return REDACTED_MARKER

    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in ancestors:
            return REDACTED_MARKER
        ancestors.add(obj_id)
        try:
            # Handle HAR/CDP style {"name": "Authorization", "value": "..."} entries.
            raw_name = value.get("name")
            if (
                isinstance(raw_name, str)
                and "value" in value
                and _is_sensitive_name(raw_name)
                and len(value) <= 3
            ):
                return {str(k): (REDACTED_MARKER if k == "value" else v) for k, v in value.items()}

            result: dict[str, object] = {}
            for key, item in value.items():
                key_str = str(key)
                if _is_sensitive_name(key_str):
                    result[key_str] = REDACTED_MARKER
                else:
                    result[key_str] = _redact_value(
                        item,
                        depth=depth + 1,
                        max_depth=max_depth,
                        ancestors=ancestors,
                        budget=budget,
                    )
            return result
        finally:
            ancestors.discard(obj_id)

    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in ancestors:
            return REDACTED_MARKER
        ancestors.add(obj_id)
        try:
            return [
                _redact_value(
                    item,
                    depth=depth + 1,
                    max_depth=max_depth,
                    ancestors=ancestors,
                    budget=budget,
                )
                for item in value
            ]
        finally:
            ancestors.discard(obj_id)

    if isinstance(value, (set, frozenset)):
        return [
            _redact_value(
                item,
                depth=depth + 1,
                max_depth=max_depth,
                ancestors=ancestors,
                budget=budget,
            )
            for item in value
        ]

    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [
            _redact_value(
                item,
                depth=depth + 1,
                max_depth=max_depth,
                ancestors=ancestors,
                budget=budget,
            )
            for item in value
        ]
    return value


def redact_mapping(data: Mapping[str, object], *, max_depth: int = 16) -> dict[str, object]:
    """Recursively redact sensitive keys from JSON-like mappings before logging/saving."""
    if max_depth < 1 or max_depth > _MAX_REDACT_DEPTH:
        raise ValueError(f"max_depth must be between 1 and {_MAX_REDACT_DEPTH}")
    budget = [_MAX_REDACT_NODES]
    redacted = _redact_value(data, depth=0, max_depth=max_depth, ancestors=set(), budget=budget)
    if isinstance(redacted, dict):
        return redacted
    return {}


_CTRL_TEXT_RE = re.compile(r"[\x00-\x1f\x7f]")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic)\s+([^\s\"'&,;]+)")
_URL_SUBSTR_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_HEADER_LINE_RE = re.compile(
    rf"(?im)(?:^|[\s{{,])[\"']?([a-z0-9_-]*(?:{_SECRET_TERMS})[a-z0-9_-]*)[\"']?(\s*:\s*)([^\r\n\"'}}]+)"
)
_JSON_SECRET_DQ_RE = re.compile(
    rf'(?i)(")((?:[a-z0-9_-]*[-_])?(?:{_SECRET_TERMS})(?:[-_][a-z0-9_-]*)?)(")(\s*:\s*)(")((?:\\.|[^"\\])*)(")'
)
_JSON_SECRET_SQ_RE = re.compile(
    rf"(?i)(')((?:[a-z0-9_-]*[-_])?(?:{_SECRET_TERMS})(?:[-_][a-z0-9_-]*)?)(')(\s*:\s*)(')((?:\\.|[^'\\])*)(')"
)
_KV_QUOTED_RE = re.compile(
    rf"(?i)((?:[a-z0-9_-]*[-_])?(?:{_SECRET_TERMS})(?:[-_][a-z0-9_-]*)?)(\s*[:=]\s*)([\"'])((?:\\.|(?!\3)[^\\])*)\3"
)
_KV_PLAIN_RE = re.compile(
    rf"(?i)((?:[a-z0-9_-]*[-_])?(?:{_SECRET_TERMS})(?:[-_][a-z0-9_-]*)?)(\s*=\s*)([^\r\n\"'&,;]+)"
)


def redact_text(text: str, *, max_chars: int = 512) -> str:
    """Scrub control chars, URL credentials/tokens, auth schemes, headers, and KV secrets."""
    if max_chars < 1:
        raise ValueError("max_chars must be positive")
    # Cap scan window defensively (keep extra margin so trailing secrets redact cleanly).
    bounded = text[: max(max_chars * 4, 4096)]
    cleaned = _CTRL_TEXT_RE.sub(" ", bounded).strip()
    cleaned = _URL_SUBSTR_RE.sub(lambda m: redact_url(m.group(0)), cleaned)
    cleaned = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)} {REDACTED_MARKER}", cleaned)
    cleaned = _JSON_SECRET_DQ_RE.sub(
        lambda m: (
            f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)}{m.group(5)}{REDACTED_MARKER}{m.group(7)}"
        ),
        cleaned,
    )
    cleaned = _JSON_SECRET_SQ_RE.sub(
        lambda m: (
            f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)}{m.group(5)}{REDACTED_MARKER}{m.group(7)}"
        ),
        cleaned,
    )
    cleaned = _KV_QUOTED_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED_MARKER}{m.group(3)}",
        cleaned,
    )
    cleaned = _KV_PLAIN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED_MARKER}", cleaned)
    cleaned = _HEADER_LINE_RE.sub(lambda m: f" {m.group(1)}{m.group(2)}{REDACTED_MARKER}", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "..."
    return cleaned or "n/a"
