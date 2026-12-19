"""Run with python -m unittest -v from the project folder."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scanner import check_line


def run_cli(*args):
    return subprocess.run([sys.executable, "scanner.py", *args],
                          text=True, capture_output=True, cwd=Path(__file__).parent)


class ScannerTests(unittest.TestCase):
    def test_formats(self):
        cases = {
            "AWS access key ID": "AKIA" + "A" * 16,
            "Google API key": "AIza" + "b" * 35,
            "GitHub token": "ghp_" + "c" * 36,
            "SendGrid key": "SG." + "d" * 22 + "." + "e" * 43,
            "Slack bot token": "xoxb-" + "1" * 10 + "-" + "2" * 10 + "-" + "f" * 24,
        }
        for label, value in cases.items():
            with self.subTest(label=label):
                self.assertEqual(list(check_line(value)), [(label, value)])
                self.assertFalse(list(check_line(value[:-1])))
                self.assertFalse(list(check_line(value + "EXTRALONGVALUE")))

    def test_no_duplicate(self):
        value = "ghp_" + "a" * 36
        self.assertEqual(list(check_line(f'token = "{value}"')), [("GitHub token", value)])

    def test_multiple_fields(self):
        line = '{"password": "demo only", "token": "practice123"}'
        self.assertEqual([name for name, _ in check_line(line)], ["Password", "Token"])

    def test_hidden(self):
        result = run_cli("samples/settings.txt")
        self.assertIn("[hidden]", result.stdout)
        self.assertNotIn("DemoOnly", result.stdout + result.stderr)

    def test_folder(self):
        result = run_cli("samples", "--show", "-v")
        self.assertEqual(result.returncode, 0)
        self.assertIn('settings.txt:3 | Password | db_password = "DemoOnly!42"', result.stdout)
        self.assertIn("keys.txt:3 | Private key header", result.stdout)
        self.assertIn("Findings: 5", result.stdout)
        self.assertIn("Scanning", result.stderr)
        self.assertNotIn("DemoOnly", result.stderr)

    def test_clean(self):
        self.assertIn("Findings: 0", run_cli("samples/clean.txt").stdout)

    def test_missing(self):
        self.assertEqual(run_cli("missing.txt").returncode, 2)

    def test_binary(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "data.bin").write_bytes(b"\x00\xff")
            result = run_cli(folder)
            self.assertIn("Skipped: 1", result.stdout)
            self.assertEqual(result.returncode, 1)

    def test_ignore_comparisons_and_placeholders(self):
        for line in ('password == "demo1234"', 'password = None', 'token = "${MY_TOKEN}"'):
            self.assertEqual(check_line(line), [])

    def test_unquoted_settings(self):
        self.assertEqual(check_line("API_KEY=practice123"), [("API key", "API_KEY=practice123")])

    def test_path_with_spaces(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder, "sample settings.txt")
            file.write_text("password = 'practice123'", encoding="utf-8")
            result = run_cli(file)
            self.assertIn("Findings: 1", result.stdout)
