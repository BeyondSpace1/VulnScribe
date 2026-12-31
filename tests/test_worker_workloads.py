import unittest

from pydantic import ValidationError

from scripts.worker_workloads import _request


class WorkloadTests(unittest.TestCase):
    def test_fixture_boundaries(self):
        for kind, field, limit in (
            ("python", "source", 500000),
            ("http", "raw_response", 200000),
        ):
            with self.subTest(kind=kind):
                request = _request(kind, True)
                self.assertEqual(len(getattr(request, field)), limit)
                self.assertEqual(len(getattr(_request(kind, False), field)), limit // 100)
                with self.assertRaises(ValidationError):
                    type(request)(**{field: getattr(request, field) + "x"})
