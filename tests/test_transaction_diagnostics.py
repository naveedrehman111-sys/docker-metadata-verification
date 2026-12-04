"""Offline diagnostic tests; no captured failing APT line is available.

Every transaction below is SYNTHETIC. These tests do not establish that any
particular transaction format caused run 47381278286, or correct its parser.
"""
import ast
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import textwrap
import unittest
from unittest import mock


WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/docker-metadata.yml'
BLOCKS = [textwrap.dedent(block) for block in re.findall(
    r"^          python3 - <<'PY'\r?\n(.*?)^          PY\r?$",
    WORKFLOW.read_text(), re.M | re.S)]
assert len(BLOCKS) == 3
TREE = ast.parse(BLOCKS[2])
DEFINITIONS = [node for node in TREE.body if isinstance(node, (
    ast.Import, ast.ImportFrom, ast.FunctionDef))]
CONTRACT = {}
exec(compile(ast.Module(body=DEFINITIONS, type_ignores=[]), str(WORKFLOW), 'exec'), CONTRACT)
RECORDS = {('fixture-package', '1:2.3-4~ubuntu.24.04', 'amd64'): []}


class TransactionDiagnosticTests(unittest.TestCase):
    def record(self, line, number=3, simulation=None):
        simulation = simulation if simulation is not None else 'SYNTHETIC\n\n' + line + '\n'
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                CONTRACT['persist_transaction_failure'](output, line, number, simulation, RECORDS)
            raw = (output/'failure.json').read_text()
            receipt = json.loads(raw)
            self.assertEqual(json.loads(stderr.getvalue()), receipt)
            self.assertEqual(receipt['token'], 'UNRECOGNIZED_TRANSACTION_LINE')
            self.assertEqual(receipt['line_sha256_utf8'], hashlib.sha256(line.encode()).hexdigest())
            self.assertEqual(receipt['simulation_sha256_utf8'], hashlib.sha256(simulation.encode()).hexdigest())
            return receipt, raw + stderr.getvalue()

    def test_original_line_numbers_and_hashes(self):
        result, _ = self.record('Inst fixture-package (', number=17)
        self.assertEqual(result['line_number'], 17)
        self.assertEqual(result['line_length'], len('Inst fixture-package ('))

    def test_public_tokens_and_punctuation_preserved_exactly(self):
        # Deliberately incomplete, synthetic record; not a proposed supported format.
        line = 'Inst fixture-package:amd64 (1:2.3-4~ubuntu.24.04 Ubuntu:24.04/noble [amd64]'
        result, _ = self.record(line)
        self.assertEqual(result['sanitized_line'], line)
        self.assertTrue(result['exact_line_retained'])

    def test_unknown_text_is_hashed(self):
        secret = 'SYNTHETIC_PRIVATE_TOKEN'
        result, raw = self.record('Inst fixture-package (' + secret)
        self.assertNotIn(secret, raw)
        self.assertIn('[REDACTED sha256=', result['sanitized_line'])
        self.assertFalse(result['exact_line_retained'])

    def test_urls_paths_and_control_characters_do_not_leak(self):
        for secret in ('https://user:password@example.invalid/private',
                       '/home/private/secret', 'Bearer:SYNTHETIC_TOKEN', '\x1b[31mSECRET'):
            with self.subTest(secret_type=secret[:4]):
                result, raw = self.record('Inst fixture-package (' + secret)
                self.assertNotIn(secret, raw)
                self.assertNotIn('\x1b', raw)
                self.assertFalse(result['exact_line_retained'])

    def test_oversized_line_is_bounded(self):
        result, raw = self.record('Inst ' + 'X'*100000)
        self.assertEqual(result['sanitized_line'], '[OVERSIZED_LINE_REDACTED]')
        self.assertLess(len(raw), 2000)

    def test_architecture_epoch_revision_tokens(self):
        line = 'Inst fixture-package:amd64 [1:2.3-4~ubuntu.24.04] ('
        result, _ = self.record(line)
        self.assertEqual(result['sanitized_line'], line)

    def test_unknown_version_is_not_invented_or_printed(self):
        result, raw = self.record('Inst fixture-package (9:99-UNVERIFIED')
        self.assertNotIn('9:99-UNVERIFIED', raw)
        self.assertFalse(result['exact_line_retained'])

    def test_actual_embedded_parser_persists_before_assertion(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base/'lists').mkdir(); (base/'report').mkdir()
            (base/'lists'/'archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64_Packages').touch()
            line = 'Inst fixture-package ('
            simulation = 'Reading package lists...\nBuilding dependency tree...\n' + line + '\n'
            (base/'simulation.txt').write_text(simulation)
            paragraph = ('Package: fixture-package\nVersion: 1:2.3-4~ubuntu.24.04\nArchitecture: amd64\n'
                         'Filename: pool/fixture-package.deb\nSHA256: ' + 'a'*64 + '\n\n')
            stderr = io.StringIO()
            with mock.patch.dict(os.environ, {'METADATA_BASE':str(base),'REPORT_DIR':str(base/'report')}), \
                 mock.patch('subprocess.check_output', return_value=paragraph) as command, \
                 contextlib.redirect_stderr(stderr):
                with self.assertRaisesRegex(AssertionError, '^UNRECOGNIZED_TRANSACTION_LINE$'):
                    exec(compile(BLOCKS[2], str(WORKFLOW), 'exec'), {})
            receipt = json.loads((base/'report'/'failure.json').read_text())
            self.assertEqual(receipt['line_number'], 3)
            self.assertEqual(receipt['sanitized_line'], line)
            self.assertEqual(receipt['stage'], 'TRANSACTION_PROVENANCE')
            self.assertEqual(command.call_count, 1)
            self.assertEqual(command.call_args.args[0][0], '/usr/lib/apt/apt-helper')
            self.assertEqual((base/'report'/'simulation.txt').read_bytes(), (base/'simulation.txt').read_bytes())
            self.assertFalse((base/'report'/'dependency-proposal.json').exists())

    def test_no_speculative_parser_change(self):
        patterns = [node.args[0].value for node in ast.walk(TREE)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'fullmatch' and node.args
                    and isinstance(node.args[0], ast.Constant)]
        self.assertIn(r'Inst (\S+)(?: \[[^]]+\])? \((\S+) .*\)', patterns)
        self.assertIn("assert match, 'UNRECOGNIZED_TRANSACTION_LINE'", BLOCKS[2])


if __name__ == '__main__':
    unittest.main(verbosity=2)
