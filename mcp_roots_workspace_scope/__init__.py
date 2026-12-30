"""MCP roots/list & notifications/roots/list_changed boundary validator."""
from .core import (
    NormalizedRoot,
    RootsFinding,
    RootsScopeError,
    RootsScopeReport,
    audit_roots_change_notification,
    audit_roots_list,
    check_path_access,
    compute_workspace_intersection,
    normalize_file_uri,
)

__version__ = "0.1.0"
__all__ = [
    "NormalizedRoot",
    "RootsFinding",
    "RootsScopeError",
    "RootsScopeReport",
    "audit_roots_change_notification",
    "audit_roots_list",
    "check_path_access",
    "compute_workspace_intersection",
    "normalize_file_uri",
]
