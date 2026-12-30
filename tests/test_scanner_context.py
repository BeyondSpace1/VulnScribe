"""Context checks using inert examples through the public scan service."""

import unittest

from vulnscribe.models import CodeScanRequest
from vulnscribe.services import ScanService


def scan(source, language="python"):
    return ScanService().scan_code(CodeScanRequest(language=language, source=source))


class ContextTests(unittest.TestCase):
    def test_pickle_examples_are_not_calls(self):
        for source in ("# pickle.loads(sample)", 'note = "pickle.loads(sample)"',
                       '"""pickle.load(file)"""'):
            with self.subTest(source=source):
                self.assertFalse(scan(source).findings)

    def test_pickle_call_keeps_location(self):
        result = scan("# example\npickle.loads(\n    sample\n)")
        self.assertEqual(len(result.findings), 1)
        item = result.findings[0]
        self.assertEqual((item.rule_id, item.line_start, item.line_end), ("VS-PY-002", 2, 4))

    def test_script_examples(self):
        for language in ("javascript", "typescript"):
            source = (
                "// node.innerHTML = note;\n"
                "/* start\neval(note);\n*/\n"
                'const text = "node.innerHTML = note";\n'
                'const url = "https://example.invalid"; node.innerHTML = text;'
            )
            result = scan(source, language)
            self.assertEqual([(f.rule_id, f.line_start) for f in result.findings],
                             [("VS-JS-002", 6)])

    def test_comment_credential_stays_redacted(self):
        marker = "SYNTHETIC_123"
        for prefix in ("# ", ""):
            result = scan(prefix + 'password = "' + marker + '"')
            self.assertEqual(len(result.findings), 1)
            item = result.findings[0]
            self.assertEqual(item.rule_id, "VS-PY-004")
            self.assertEqual("comment" in item.title.lower(), bool(prefix))
            self.assertNotIn(marker, result.model_dump_json())
