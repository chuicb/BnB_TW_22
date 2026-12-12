"""Generator check mode must not overwrite stale or missing output."""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
GENERATORS = (
    ('gen_opcodes_ts.py', 'ts/src/protocol/opcodes.ts'),
    ('gen_cp950.py', 'ts/src/wire/cp950-table.ts'),
    ('gen_oracle_vectors.py', 'ts/test/oracle-vectors.json'),
)


class GeneratorCheckTest(unittest.TestCase):
    def test_check_rejects_stale_and_missing_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for directory in ('tools', 'protocol', 'server', 'ts/src/protocol', 'ts/src/wire', 'ts/test'):
                (root / directory).mkdir(parents=True, exist_ok=True)
            for name, _ in GENERATORS:
                shutil.copyfile(ROOT / 'tools' / name, root / 'tools' / name)
            shutil.copyfile(ROOT / 'protocol/opcodes.json', root / 'protocol/opcodes.json')
            shutil.copyfile(ROOT / 'server/bnb_codec.py', root / 'server/bnb_codec.py')
            for name, output in GENERATORS:
                with self.subTest(generator=name):
                    target = root / output
                    target.write_bytes(b'stale output')
                    cmd = [sys.executable, str(root / 'tools' / name), '--check']
                    stale = subprocess.run(cmd, capture_output=True)
                    self.assertNotEqual(stale.returncode, 0, f'{name} accepted stale output')
                    self.assertEqual(target.read_bytes(), b'stale output')
                    target.unlink()
                    missing = subprocess.run(cmd, capture_output=True)
                    self.assertNotEqual(missing.returncode, 0, f'{name} accepted a missing output')
                    self.assertFalse(target.exists())
                    generate = subprocess.run(cmd[:-1], capture_output=True)
                    self.assertEqual(generate.returncode, 0, generate.stderr.decode())
                    content = target.read_bytes()
                    correct = subprocess.run(cmd, capture_output=True)
                    self.assertEqual(correct.returncode, 0, correct.stderr.decode())
                    self.assertEqual(target.read_bytes(), content)


if __name__ == '__main__':
    unittest.main()
