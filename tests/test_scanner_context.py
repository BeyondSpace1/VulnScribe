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

    def test_php_comments_and_quoted_examples_keep_adjacent_calls(self):
        source = (
            '<?php echo "eval(note)"; /* require $doc;\n'
            'eval($example); */ include $view; # eval($sample);\n'
            'mysql_query("SELECT " . $field); // eval($note);'
        )
        items = scan(source, "php").findings
        self.assertEqual({(f.rule_id, f.line_start) for f in items},
                         {("VS-PHP-003", 2), ("VS-PHP-002", 3)})

    def test_multiline_evidence_and_comparisons(self):
        for language in ("javascript", "typescript"):
            source = "a.innerHTML == b;\r\na.innerHTML /* gap */\r\n = text;"
            items = scan(source, language).findings
            self.assertEqual(len(items), 1)
            self.assertEqual((items[0].line_start, items[0].line_end), (2, 3))
            self.assertIn("= text", items[0].evidence)

    def test_go_preserves_address_and_skips_comment(self):
        source = (
            '/* http.ListenAndServe(":8123", router) */\n'
            'http.ListenAndServe(\n  /* bind */\n  ":8124", router)'
        )
        items = scan(source, "go").findings
        self.assertEqual(len(items), 1)
        self.assertEqual((items[0].line_start, items[0].line_end), (2, 4))
        self.assertIn(":8124", items[0].evidence)

    def test_go_raw_text_cannot_start_a_block_comment(self):
        source = 'note := `/*\nhttp.ListenAndServe(":8181", test)`\nhttp.ListenAndServe(":8182", app)'
        items = scan(source, "go").findings
        self.assertEqual([item.line_start for item in items], [3])
