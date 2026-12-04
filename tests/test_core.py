import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from secretsentry.core import scan_tree, redact

FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"


class SentryTest(unittest.TestCase):
    def test_aws_key_detected_and_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "config.txt"), "w") as fh:
                fh.write(f"key = {FAKE_AWS}\n")
            findings = scan_tree(tmp)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].kind, "AWS access key")
            self.assertNotIn("IOSFODNN7", findings[0].preview)

    def test_clean_tree_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "readme.md"), "w") as fh:
                fh.write("# nothing sensitive here\n")
            self.assertEqual(scan_tree(tmp), [])

    def test_redact_hides_value(self):
        self.assertEqual(redact("supersecretvalue"), "supe...")
        self.assertEqual(redact("abc"), "****")


if __name__ == "__main__":
    unittest.main()
