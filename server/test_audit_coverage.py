"""The opcode inventory must state what its heuristic can and cannot prove."""
import ast
import importlib.util
import pathlib
import subprocess
import sys
import unittest

TOOL = pathlib.Path(__file__).resolve().parents[1] / 'tools' / 'audit_coverage.py'
spec = importlib.util.spec_from_file_location('coverage_audit', TOOL)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class CoverageAuditTest(unittest.TestCase):
    def test_literal_matching_is_a_heuristic_not_a_dispatch_proof(self):
        tree = ast.parse('''
class Example:
    def test(self, op):
        if op != 42: return True
        if op in (3, 7): return True
''')
        # Even != is matched, showing why a match alone cannot prove dispatch.
        self.assertEqual(module.dispatched_opcodes(tree), {3, 7, 42})

    def test_output_marks_unknowns_and_exit_one_as_review_candidates(self):
        result = subprocess.run([sys.executable, str(TOOL), '--verbose'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('not matched (review candidates)', result.stdout)
        self.assertIn('layout may be unverified', result.stdout)
        self.assertIn('do not prove reachability or implementation', result.stdout)
        self.assertNotIn('layout known, meaning not', result.stdout)
        self.assertIn('op 330', result.stdout)


if __name__ == '__main__':
    unittest.main()
