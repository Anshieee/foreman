"""A UTF-16 BOM text file is read for secrets; a real binary is not (issue #188)."""
import os
import unittest

from tests_support import GitRepoCase  # first: it puts plugin/ on sys.path
from foreman import detector
from test_gate import terminal

# A made-up token in a known format (ghp_ + 36 chars), as the issue describes.
TOKEN = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
SECRET_LINE = "token = '" + TOKEN + "'\n"


def write_utf16(path, text, bom=b"\xff\xfe"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(text.encode("utf-16"))  # writes BOM + UTF-16 LE content


def write_utf16_be(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(b"\xfe\xff" + text.encode("utf-16-be"))


class Utf16BomSecrets(GitRepoCase):
    def setUp(self):
        super().setUp()
        self.write("app.py", "x = 1\n")
        self.commit("base")

    def says(self, command):
        d = terminal(command, self.root) or {}
        return d.get("action", "pass"), d.get("message", "")

    def test_untracked_utf16_bom_with_secret_is_refused(self):
        write_utf16(os.path.join(self.root, "deploy.ps1"), SECRET_LINE)
        action, message = self.says("git add deploy.ps1 && git commit -m x")
        self.assertEqual(action, "block")
        self.assertIn("[secret]", message)
        self.assertIn("deploy.ps1", message)

    def test_staged_utf16_bom_with_secret_is_refused(self):
        # staged (index) case: file is added to index, scanned via --cached diff
        write_utf16(os.path.join(self.root, "deploy.ps1"), SECRET_LINE)
        self.git("add", "deploy.ps1")
        report = detector.scan_worktree(detector.Repo(self.root), staged_only=True, include_untracked=False)
        secrets = [f for f in report.findings if f.rule == "secret"]
        self.assertTrue(secrets, report.findings)
        self.assertTrue(any("deploy.ps1" in f.file for f in secrets))

    def test_committed_on_branch_utf16_bom_with_secret_is_refused(self):
        write_utf16(os.path.join(self.root, "deploy.ps1"), SECRET_LINE)
        self.commit("add script")
        report = detector.scan_range(detector.Repo(self.root), "HEAD~1", "HEAD")
        secrets = [f for f in report.findings if f.rule == "secret"]
        self.assertTrue(secrets, report.findings)
        self.assertTrue(any("deploy.ps1" in f.file for f in secrets))

    def test_untracked_utf16_be_bom_with_secret_is_refused(self):
        write_utf16_be(os.path.join(self.root, "deploy.ps1"), SECRET_LINE)
        action, message = self.says("git add deploy.ps1 && git commit -m x")
        self.assertEqual(action, "block")
        self.assertIn("[secret]", message)

    def test_real_binary_is_still_not_a_finding(self):
        # an image-like binary (contains NULs, no BOM) must remain silent
        path = os.path.join(self.root, "logo.png")
        with open(path, "wb") as fh:
            fh.write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 128 + b"not a token")
        action, message = self.says("git add logo.png && git commit -m x")
        self.assertEqual(action, "pass")
        # archive-like binary
        path2 = os.path.join(self.root, "data.zip")
        with open(path2, "wb") as fh:
            fh.write(b"PK\x03\x04" + b"\x00" * 200)
        action2, _ = self.says("git add data.zip && git commit -m x")
        self.assertEqual(action2, "pass")

    def test_utf16_bom_clean_file_is_not_a_finding(self):
        write_utf16(os.path.join(self.root, "notes.txt"), "just a note\nhello\n")
        action, _ = self.says("git add notes.txt && git commit -m x")
        self.assertEqual(action, "pass")


if __name__ == "__main__":
    unittest.main()
