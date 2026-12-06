import tempfile
import unittest
from pathlib import Path
from scopecheck.scanner import scan


class ScannerTests(unittest.TestCase):
    def test_finds_and_redacts_secret(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text('api_key = "supersecret-value-123"\n', encoding="utf-8")
            report = scan(root)
            self.assertEqual(report["files_scanned"], 1)
            self.assertEqual(report["findings"][0]["rule"], "SC001")
            self.assertNotIn("supersecret-value-123", report["findings"][0]["evidence"])

    def test_skips_dependency_directories_and_exclusions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "bad.py").write_text("eval(x)\n", encoding="utf-8")
            (root / "generated").mkdir()
            (root / "generated" / "gen.py").write_text("eval(x)\n", encoding="utf-8")
            (root / "src.py").write_text("print('ok')\n", encoding="utf-8")
            report = scan(root, ["generated"])
            self.assertEqual(report["files_scanned"], 1)
            self.assertEqual(report["findings"], [])

    def test_marks_heuristic_and_counts_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "main.js").write_text("const x = eval(input);\n", encoding="utf-8")
            report = scan(root)
            self.assertEqual(report["files_scanned"], 1)
            self.assertEqual(report["findings"][0]["confidence"], "heuristic")
            self.assertEqual(report["findings"][0]["line"], 1)

    def test_rejects_file_as_scan_root(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / "x.py"
            file.write_text("pass", encoding="utf-8")
            with self.assertRaises(ValueError):
                scan(file)


if __name__ == "__main__":
    unittest.main()
