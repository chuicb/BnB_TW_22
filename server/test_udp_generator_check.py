"""A stale golden check must not rewrite either of the caller's files."""
import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('udp_vector_generator', ROOT / 'tools' / 'gen_udp_vectors.py')
assert spec and spec.loader
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


class UdpGeneratorCheckTest(unittest.TestCase):
    def test_stale_vector_and_scenario_checks_do_not_mutate_files(self):
        committed_vector = (ROOT / 'ts/test/udp-relay-vectors.json').read_bytes()
        committed_scenario = (ROOT / 'ts/test/udp-relay-scenarios.json').read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            vector = pathlib.Path(tmp) / 'vectors.json'
            scenario = pathlib.Path(tmp) / 'scenarios.json'
            with patch.object(generator, 'OUT', str(vector)), patch.object(generator, 'SCEN', str(scenario)), \
                 patch.object(sys, 'argv', ['gen_udp_vectors.py', '--check']), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                for vector_data, scenario_data in ((b'stale vector', committed_scenario),
                                                   (committed_vector, b'stale scenario')):
                    vector.write_bytes(vector_data)
                    scenario.write_bytes(scenario_data)
                    self.assertEqual(generator.main(), 1)
                    self.assertEqual(vector.read_bytes(), vector_data)
                    self.assertEqual(scenario.read_bytes(), scenario_data)


if __name__ == '__main__':
    unittest.main()
