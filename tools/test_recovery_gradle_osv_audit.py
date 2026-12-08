#!/usr/bin/env python3
import unittest
import recovery_gradle_osv_audit as audit

class CoverageTests(unittest.TestCase):
    def test_empty_and_matches(self):
        self.assertEqual(audit.scan([{},{}], lambda q:{"results":[{},{"vulns":[{"id":"OSV-test"}]}]}),[set(),{"OSV-test"}])
    def test_short_response(self):
        with self.assertRaises(ValueError):
            audit.scan([{},{}],lambda q:{"results":[{}]})
    def test_pagination(self):
        calls = []
        def mock(q):
            calls.append(q)
            return {"results":[{"vulns":[{"id":"B"}]}]} if len(calls)>1 else {"results":[{"vulns":[{"id":"A"}],"next_page_token":"next"},{}]}
        self.assertEqual(audit.scan([{"version":"1"},{"version":"2"}],mock),[{"A","B"},set()])
        self.assertEqual(calls[1],[{"version":"1","page_token":"next"}])
    def test_repeated_token(self):
        with self.assertRaises(ValueError):
            audit.scan([{}],lambda q:{"results":[{"next_page_token":"loop"}]})
    def test_invalid_advisory(self):
        with self.assertRaises(ValueError):
            audit.scan([{}],lambda q:{"results":[{"vulns":[{}]}]})
    def test_unknown_result(self):
        with self.assertRaises(ValueError):
            audit.scan([{}],lambda q:{"results":[{"error":"unknown"}]})
    def test_batches(self):
        self.assertEqual(audit.scan([{}]*172,lambda q:{"results":[{} for _ in q]}),[set() for _ in range(172)])

if __name__=="__main__":
    unittest.main(verbosity=2)
