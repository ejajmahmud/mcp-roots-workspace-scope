"""Core URI normalization, escape blocking, and workspace intersection for MCP roots."""
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlparse


SENSITIVE_SEGMENTS = {
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".env",
    ".git",
    "id_rsa",
    "id_ed25519",
    "credentials",
}
SENSITIVE_SYSTEM_PREFIXES = ("/etc", "/proc", "/sys", "/dev", "/var/run", "/root")
WINDOWS_DRIVE_RE = re.compile(r"^/[A-Za-z]:(?:/|$)")


class RootsScopeError(ValueError):
    """Raised when an MCP roots payload or URI cannot be parsed."""


@dataclass(frozen=True)
class NormalizedRoot:
    """Canonical representation of an MCP file:// root."""

    raw_uri: str
    canonical_path: str
    name: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {"raw_uri": self.raw_uri, "canonical_path": self.canonical_path, "name": self.name}


@dataclass(frozen=True)
class RootsFinding:
    """Single security or capability violation from an MCP roots audit."""

    code: str
    severity: str
    target: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "target": self.target,
            "message": self.message,
        }


@dataclass(frozen=True)
class RootsScopeReport:
    """Aggregated audit result for MCP roots boundaries."""

    valid: bool
    normalized_roots: List[NormalizedRoot] = field(default_factory=list)
    intersection_paths: List[str] = field(default_factory=list)
    findings: List[RootsFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "normalized_roots": [r.to_dict() for r in self.normalized_roots],
            "intersection_paths": list(self.intersection_paths),
            "findings": [f.to_dict() for f in self.findings],
        }


def _normalize_posix_like(path: str) -> str:
    cleaned = path.replace("\\", "/")
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    if len(cleaned) >= 3 and cleaned[0] == "/" and cleaned[2] == ":" and cleaned[1].isalpha():
        drive = cleaned[1].upper()
        rest = posixpath.normpath(cleaned[3:] or "/")
        if rest == ".":
            return f"/{drive}:/"
        if not rest.startswith("/"):
            rest = "/" + rest
        return f"/{drive}:{rest}"
    return posixpath.normpath(cleaned)


def normalize_file_uri(uri: str) -> Tuple[str, List[RootsFinding]]:
    """Normalize a file:// URI and inspect for UNC, traversal, root-FS, or sensitive escapes."""
    if not isinstance(uri, str) or not uri.strip():
        raise RootsScopeError("root URI must be a non-empty string")
    raw = uri.strip()
    findings: List[RootsFinding] = []

    if raw.startswith("\\\\") or raw.startswith("//"):
        findings.append(
            RootsFinding("ROOT_UNC_PATH_BLOCKED", "error", raw, "UNC network share paths are forbidden")
        )
        return "", findings

    parsed = urlparse(raw)
    if parsed.scheme.lower() != "file":
        findings.append(
            RootsFinding("ROOT_SCHEME_NOT_FILE", "error", raw, f"Only file:// URIs are allowed, got '{parsed.scheme}'")
        )
        return "", findings

    if parsed.netloc and parsed.netloc.lower() not in {"localhost"}:
        findings.append(
            RootsFinding(
                "ROOT_UNC_HOST_BLOCKED",
                "error",
                raw,
                f"Remote host '{parsed.netloc}' in file:// URI (UNC escape) is forbidden",
            )
        )
        return "", findings

    decoded_path = unquote(parsed.path).replace("\\", "/")
    if not decoded_path:
        findings.append(RootsFinding("ROOT_PATH_EMPTY", "error", raw, "file:// URI has an empty path"))
        return "", findings

    raw_segments = [seg for seg in decoded_path.split("/") if seg]
    if any(seg == ".." for seg in raw_segments):
        findings.append(
            RootsFinding(
                "ROOT_PARENT_TRAVERSAL",
                "error",
                raw,
                "Parent traversal segment '..' detected in root URI",
            )
        )

    canonical = _normalize_posix_like(decoded_path)
    if canonical in {"/", "//"} or (WINDOWS_DRIVE_RE.match(canonical) and len(canonical) <= 4):
        findings.append(
            RootsFinding(
                "ROOT_FILESYSTEM_TOO_BROAD",
                "error",
                raw,
                f"Root '{canonical}' exposes an entire filesystem or drive",
            )
        )

    lowered_segments = {seg.lower() for seg in canonical.split("/") if seg}
    hit_sensitive = sorted(lowered_segments & SENSITIVE_SEGMENTS)
    if hit_sensitive:
        findings.append(
            RootsFinding(
                "ROOT_SENSITIVE_DIR_BLOCKED",
                "error",
                raw,
                f"Root targets sensitive path component(s): {', '.join(hit_sensitive)}",
            )
        )

    for sys_prefix in SENSITIVE_SYSTEM_PREFIXES:
        if canonical == sys_prefix or canonical.startswith(sys_prefix + "/"):
            findings.append(
                RootsFinding(
                    "ROOT_SYSTEM_DIR_BLOCKED",
                    "error",
                    raw,
                    f"Root targets restricted system path '{sys_prefix}'",
                )
            )
            break

    return canonical, findings


def _is_subpath(child: str, parent: str) -> bool:
    c = child.rstrip("/") or "/"
    p = parent.rstrip("/") or "/"
    if c == p:
        return True
    if p == "/":
        return False
    return c.startswith(p + "/")


def compute_workspace_intersection(
    client_paths: Sequence[str],
    allowed_paths: Sequence[str],
) -> List[str]:
    """Compute the least-privilege intersection of two normalized root sets."""
    intersections: List[str] = []
    for c_path in client_paths:
        for a_path in allowed_paths:
            if _is_subpath(c_path, a_path):
                chosen = c_path
            elif _is_subpath(a_path, c_path):
                chosen = a_path
            else:
                continue
            if chosen not in intersections:
                intersections.append(chosen)

    # Deduplicate shadowed subpaths where a narrower or equal intersection already exists
    return sorted(intersections)


def check_path_access(target_path: str, allowed_roots: Sequence[str]) -> bool:
    """Verify whether a normalized or raw target path falls inside any allowed root."""
    if not isinstance(target_path, str) or not target_path.strip():
        return False
    raw = target_path.strip()
    if raw.startswith("file://"):
        norm, findings = normalize_file_uri(raw)
        if any(f.severity == "error" for f in findings) or not norm:
            return False
    else:
        decoded = unquote(raw).replace("\\", "/")
        if ".." in [s for s in decoded.split("/") if s]:
            return False
        norm = _normalize_posix_like(decoded)
        if {s.lower() for s in norm.split("/") if s} & SENSITIVE_SEGMENTS:
            return False

    return any(_is_subpath(norm, root) for root in allowed_roots)


def audit_roots_list(
    roots: Any,
    *,
    allowed_workspaces: Optional[Sequence[str]] = None,
) -> RootsScopeReport:
    """Audit an MCP roots/list response and compute least-privilege workspace mask."""
    if not isinstance(roots, list):
        raise RootsScopeError("roots must be a list of root objects")

    findings: List[RootsFinding] = []
    normalized: List[NormalizedRoot] = []
    safe_client_paths: List[str] = []

    for idx, entry in enumerate(roots):
        if not isinstance(entry, dict) or "uri" not in entry:
            raise RootsScopeError(f"roots[{idx}] must be an object with 'uri'")
        uri = entry["uri"]
        name = str(entry.get("name", ""))
        canonical, uri_findings = normalize_file_uri(uri)
        findings.extend(uri_findings)
        if canonical and not any(f.severity == "error" for f in uri_findings):
            normalized.append(NormalizedRoot(raw_uri=uri, canonical_path=canonical, name=name))
            safe_client_paths.append(canonical)

    if allowed_workspaces is not None:
        safe_allowed: List[str] = []
        for ws in allowed_workspaces:
            ws_norm, ws_findings = normalize_file_uri(ws)
            if any(f.severity == "error" for f in ws_findings):
                findings.extend(ws_findings)
            elif ws_norm:
                safe_allowed.append(ws_norm)
        intersection = compute_workspace_intersection(safe_client_paths, safe_allowed)
        if safe_client_paths and not intersection:
            findings.append(
                RootsFinding(
                    "WORKSPACE_INTERSECTION_EMPTY",
                    "error",
                    "roots",
                    "Client roots have zero overlap with allowed_workspaces",
                )
            )
    else:
        intersection = sorted(set(safe_client_paths))

    has_error = any(f.severity == "error" for f in findings)
    return RootsScopeReport(
        valid=not has_error,
        normalized_roots=normalized,
        intersection_paths=intersection,
        findings=findings,
    )


def audit_roots_change_notification(
    previous_roots: Sequence[Dict[str, Any]],
    updated_roots: Sequence[Dict[str, Any]],
    *,
    list_changed_capability: bool,
    allowed_workspaces: Optional[Sequence[str]] = None,
    allow_scope_expansion: bool = False,
) -> RootsScopeReport:
    """Validate notifications/roots/list_changed against declared capability and scope expansion rules."""
    prev_report = audit_roots_list(list(previous_roots), allowed_workspaces=allowed_workspaces)
    next_report = audit_roots_list(list(updated_roots), allowed_workspaces=allowed_workspaces)
    findings = list(next_report.findings)

    if not list_changed_capability:
        findings.append(
            RootsFinding(
                "LIST_CHANGED_CAPABILITY_DISABLED",
                "error",
                "capabilities.roots.listChanged",
                "Received notifications/roots/list_changed when listChanged capability is false",
            )
        )

    if not allow_scope_expansion:
        prev_paths = [r.canonical_path for r in prev_report.normalized_roots]
        for nr in next_report.normalized_roots:
            if not any(_is_subpath(nr.canonical_path, p) for p in prev_paths):
                findings.append(
                    RootsFinding(
                        "ROOT_SCOPE_EXPANSION_BLOCKED",
                        "error",
                        nr.raw_uri,
                        f"Updated root '{nr.canonical_path}' expands beyond prior roots",
                    )
                )

    return RootsScopeReport(
        valid=not any(f.severity == "error" for f in findings),
        normalized_roots=next_report.normalized_roots,
        intersection_paths=next_report.intersection_paths,
        findings=findings,
    )
