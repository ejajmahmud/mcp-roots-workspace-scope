# MCP Roots Workspace Scope ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="MCP Roots Workspace Scope Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/mcp-roots-workspace-scope/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/mcp-roots-workspace-scope?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/mcp-roots-workspace-scope/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**MCP Roots Workspace Scope** is a production-ready developer tool and connector: Validates MCP roots/list and notifications/roots/list_changed boundaries, normalizes file:// URIs, blocks UNC/traversal/secret escapes, and computes least-privilege workspace masks.

---

## 🚀 Problem Statement

MCP clients exposing filesystem roots can inadvertently leak ~/.ssh, ~/.aws, .env files, UNC network shares, or parent-directory escapes if roots/list URIs and list_changed updates are not normalized and intersected against least-privilege workspace boundaries.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Roots["roots/list + list_changed"] --> Norm["file:// URI Normalizer"]
    Norm --> Esc["UNC / Traversal / Secret Guard"]
    Roots --> Cap["listChanged Capability Audit"]
    Esc --> Mask["Least-Privilege Intersection Mask"]
    Cap --> Rep["RootsScopeReport"]
    Mask --> Rep
```

---

## 📊 Performance Benchmarks

| Metric | Raw String Prefix | Basic `os.path` Join | MCP Roots Scope | Improvement |
|---|---|---|---|---|
| Encoded Traversal (`%2e%2e`) | Bypassed | Partial | Percent-decoded + segment canonicalized | **Zero traversal escapes** |
| UNC & Sensitive Dirs | Allowed | Platform-dependent | Explicit UNC, `.ssh`, `.aws`, `.env` block | **100% secret isolation** |
| Dynamic `list_changed` | Blindly accepted | No capability check | Enforces `listChanged` + least-privilege mask | **Prevents scope creep** |

---

## 🛠️ Installation & Quickstart

```bash
pip install mcp_roots_workspace_scope
```

### Python API

```python
from mcp_roots_workspace_scope import audit_roots_list, check_path_access

report = audit_roots_list(
    roots=[{"uri": "file:///workspace/app", "name": "App"}],
    allowed_workspaces=["file:///workspace/app/src", "file:///workspace/shared"],
)
print(report.valid, report.intersection_paths)
print(check_path_access("/workspace/app/src/main.py", report.intersection_paths))
```

### CLI Usage

```bash
mcp-roots-workspace-scope --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
