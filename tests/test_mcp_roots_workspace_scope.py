import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_roots_workspace_scope import (
    RootsScopeError,
    audit_roots_change_notification,
    audit_roots_list,
    check_path_access,
    normalize_file_uri,
)
from mcp_roots_workspace_scope.cli import main


class TestMcpRootsWorkspaceScope(unittest.TestCase):
    def test_valid_roots_and_least_privilege_intersection(self):
        report = audit_roots_list(
            roots=[{"uri": "file:///workspace/monorepo", "name": "Repo"}],
            allowed_workspaces=["file:///workspace/monorepo/services/api"],
        )
        self.assertTrue(report.valid)
        self.assertEqual(report.intersection_paths, ["/workspace/monorepo/services/api"])
        self.assertTrue(check_path_access("/workspace/monorepo/services/api/app.py", report.intersection_paths))
        self.assertFalse(check_path_access("/workspace/monorepo/secrets/.env", report.intersection_paths))

    def test_blocks_unc_traversal_and_sensitive_dirs(self):
        for bad_uri, expected_code in [
            ("file://nas-server/share/code", "ROOT_UNC_HOST_BLOCKED"),
            ("file:///workspace/app/%2e%2e/etc", "ROOT_PARENT_TRAVERSAL"),
            ("file:///home/user/.ssh", "ROOT_SENSITIVE_DIR_BLOCKED"),
            ("file:///home/user/.aws", "ROOT_SENSITIVE_DIR_BLOCKED"),
            ("file:///", "ROOT_FILESYSTEM_TOO_BROAD"),
            ("https://example.com/repo", "ROOT_SCHEME_NOT_FILE"),
        ]:
            _, findings = normalize_file_uri(bad_uri)
            self.assertIn(expected_code, {f.code for f in findings})

    def test_windows_drive_uri_normalization(self):
        canonical, findings = normalize_file_uri("file:///C:/Users/dev/project/")
        self.assertEqual(findings, [])
        self.assertEqual(canonical, "/C:/Users/dev/project")

    def test_list_changed_capability_and_expansion_guard(self):
        rep = audit_roots_change_notification(
            previous_roots=[{"uri": "file:///workspace/app"}],
            updated_roots=[{"uri": "file:///workspace/other"}],
            list_changed_capability=False,
        )
        codes = {f.code for f in rep.findings}
        self.assertFalse(rep.valid)
        self.assertIn("LIST_CHANGED_CAPABILITY_DISABLED", codes)
        self.assertIn("ROOT_SCOPE_EXPANSION_BLOCKED", codes)

    def test_invalid_inputs_raise_error(self):
        with self.assertRaises(RootsScopeError):
            normalize_file_uri("")
        with self.assertRaises(RootsScopeError):
            audit_roots_list("not-a-list")

    def test_cli_demo_and_input_file(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertTrue(demo["reports"][0]["valid"])
        self.assertFalse(demo["reports"][1]["valid"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "roots.json"
            p.write_text(
                json.dumps(
                    {
                        "roots": [{"uri": "file:///workspace/proj"}],
                        "allowed_workspaces": ["file:///workspace/proj/src"],
                    }
                ),
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
