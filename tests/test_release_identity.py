"""Offline fixtures execute the verifier extracted from the actual workflow.

Fixtures supply controlled gpgv status, not genuine signatures. Runtime always
invokes real gpgv first. No network, APT, services or workflow dispatch occurs.
"""
import ast
import copy
import contextlib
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
BLOCKS = [textwrap.dedent(match) for match in re.findall(
    r"^          python3 - <<'PY'\r?\n(.*?)^          PY\r?$",
    WORKFLOW.read_text(), re.M | re.S)]
assert len(BLOCKS) == 3, 'WORKFLOW_PYTHON_BLOCK_COUNT_CHANGED'
for block in BLOCKS:
    compile(block, str(WORKFLOW), 'exec')
TREE = ast.parse(BLOCKS[1])
# Load definitions only; the actual main() (subprocess/filesystem work) is not run.
DEFINITIONS = [node for node in TREE.body if isinstance(node, (
    ast.Import, ast.ImportFrom, ast.Assign, ast.FunctionDef, ast.ClassDef))]
VERIFIER = {}
exec(compile(ast.Module(body=DEFINITIONS, type_ignores=[]), str(WORKFLOW), 'exec'), VERIFIER)
verify = VERIFIER['verify_signed_identity']
policy = VERIFIER['release_policy']
Failure = VERIFIER['ReleaseVerificationError']


def fields_for(origin='Ubuntu', suite='noble'):
    result = {'Origin': origin, 'Label': 'Ubuntu' if origin == 'Ubuntu' else 'Docker CE',
              'Suite': suite, 'Architectures': 'amd64 arm64',
              'Components': 'main restricted universe multiverse' if origin == 'Ubuntu' else 'stable edge test nightly'}
    if origin == 'Ubuntu':
        result['Codename'] = 'noble'
    return result


def signed_text(fields):
    return ('-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n' +
            '\n'.join(f'{key}: {value}' for key, value in fields.items()) +
            '\n-----BEGIN PGP SIGNATURE-----\nSYNTHETIC_FIXTURE\n-----END PGP SIGNATURE-----\n')


def status_for(origin='Ubuntu', primary=None):
    primary = primary or policy(origin, 'noble')['primary']
    signer = primary if origin == 'Ubuntu' else 'D3306A018370199E527AE7997EA0A9C3F273FCD8'
    return f'[GNUPG:] VALIDSIG {signer} 2026-12-04 1796373681 0 4 0 1 10 01 {primary}\n'


class ReleaseIdentityTests(unittest.TestCase):
    def check(self, fields, origin='Ubuntu', suite='noble', status=None, code=0):
        return verify(signed_text(fields), status if status is not None else status_for(origin),
                      code, policy(origin, suite), 'synthetic-approved-release')

    def rejected(self, fields, field, origin='Ubuntu', suite='noble', **kwargs):
        with self.assertRaises(Failure) as caught:
            self.check(fields, origin, suite, **kwargs)
        self.assertEqual(caught.exception.receipt['field'], field)
        return caught.exception.receipt

    def test_A_correct_ubuntu_identity(self):
        for suite in ('noble', 'noble-updates', 'noble-security'):
            with self.subTest(suite=suite):
                self.assertEqual(self.check(fields_for(suite=suite), suite=suite)['Codename'], 'noble')

    def test_B_correct_docker_without_codename(self):
        result = self.check(fields_for('Docker'), 'Docker')
        self.assertNotIn('Codename', result)
        self.assertEqual(result['Label'], 'Docker CE')

    def test_C_incorrect_origin(self):
        fields = fields_for(); fields['Origin'] = 'Debian'
        self.rejected(fields, 'Origin')

    def test_D_incorrect_suite(self):
        fields = fields_for(); fields['Suite'] = 'jammy'
        error = self.rejected(fields, 'Suite')
        self.assertEqual((error['expected'], error['observed']), ('noble', 'jammy'))

    def test_E_incorrect_codename(self):
        for origin in ('Ubuntu', 'Docker'):
            with self.subTest(origin=origin):
                fields = fields_for(origin); fields['Codename'] = 'jammy'
                self.rejected(fields, 'Codename', origin)

    def test_F_missing_required_fields(self):
        for origin in ('Ubuntu', 'Docker'):
            names = ['Origin', 'Label', 'Suite', 'Architectures', 'Components']
            if origin == 'Ubuntu': names.append('Codename')
            for name in names:
                with self.subTest(origin=origin, field=name):
                    fields = fields_for(origin); del fields[name]
                    error = self.rejected(fields, name, origin)
                    self.assertEqual(error['observed'], '[MISSING]')

    def test_G_malformed_release(self):
        text = signed_text(fields_for())
        for changed in (text.replace('Origin: Ubuntu', 'Origin Ubuntu'),
                        text.replace('Origin: Ubuntu', 'Origin: Ubuntu\nOrigin: Ubuntu'),
                        text.replace('-----BEGIN PGP SIGNED MESSAGE-----', 'INVALID'),
                        text.replace('-----BEGIN PGP SIGNATURE-----', 'INVALID')):
            with self.subTest(sample=changed[:30]):
                with self.assertRaises(Failure) as caught:
                    verify(changed, status_for(), 0, policy('Ubuntu', 'noble'), 'synthetic-approved-release')
                self.assertEqual(caught.exception.receipt['token'], 'RELEASE_METADATA_MALFORMED')

    def test_H_incorrect_signing_identity(self):
        for origin in ('Ubuntu', 'Docker'):
            with self.subTest(origin=origin):
                error = self.rejected(fields_for(origin), 'SigningPrimaryFingerprint', origin,
                                      status=status_for(origin, primary='F' * 40))
                self.assertEqual(error['token'], 'SIGNING_IDENTITY_INVALID')

    def test_I_unexpected_architecture(self):
        for value in ('arm64', 'amd64 unknownarch', 'amd64 amd64', ''):
            with self.subTest(value=value):
                fields = fields_for(); fields['Architectures'] = value
                self.rejected(fields, 'Architectures')

    def test_J_complete_identity_verification(self):
        inputs = [('Ubuntu', 'noble'), ('Ubuntu', 'noble-updates'),
                  ('Ubuntu', 'noble-security'), ('Docker', 'noble')]
        self.assertEqual(len([self.check(fields_for(origin, suite), origin, suite) for origin, suite in inputs]), 4)

    def test_docker_optional_codename_must_match(self):
        fields = fields_for('Docker'); fields['Codename'] = 'noble'
        self.assertEqual(self.check(fields, 'Docker')['Codename'], 'noble')
        fields['Codename'] = ''
        self.rejected(fields, 'Codename', 'Docker')

    def test_wrong_label_and_component(self):
        for field, value in [('Label','Ubuntu'), ('Components','nightly'), ('Components','stable unknown')]:
            with self.subTest(field=field, value=value):
                fields = fields_for('Docker'); fields[field] = value
                self.rejected(fields, field, 'Docker')

    def test_bad_missing_or_malformed_signature_status(self):
        for status, code in [('',0),('[GNUPG:] BADSIG untrusted',1),('[GNUPG:] VALIDSIG broken',0),(status_for(),1)]:
            with self.subTest(status=status, code=code):
                error = self.rejected(fields_for(), 'Signature', status=status, code=code)
                self.assertEqual(error['token'], 'RELEASE_SIGNATURE_INVALID')

    def test_safe_diagnostics_redact_untrusted_text(self):
        secret = 'Bearer SYNTHETIC_SECRET_DO_NOT_PRINT\x1b[31m'
        fields = fields_for(); fields['Origin'] = secret
        error = self.rejected(fields, 'Origin')
        serialized = json.dumps(error)
        self.assertNotIn('SYNTHETIC_SECRET', serialized)
        self.assertIn('[REDACTED sha256=', serialized)
        self.assertEqual(error['expected'], 'Ubuntu')

    def test_crlf_and_identity_conservation(self):
        fields = fields_for(); original = copy.deepcopy(fields)
        result = verify(signed_text(fields).replace('\n','\r\n'), status_for(), 0, policy('Ubuntu','noble'), 'synthetic-approved-release')
        self.assertEqual(fields, original)
        self.assertEqual(result, original)

    def test_main_persists_only_sanitized_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base/'lists').mkdir(); (base/'report').mkdir()
            names = [('archive.ubuntu.com_ubuntu_dists_noble_InRelease','Ubuntu','noble'),
                     ('archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease','Ubuntu','noble-updates'),
                     ('security.ubuntu.com_ubuntu_dists_noble-security_InRelease','Ubuntu','noble-security'),
                     ('download.docker.com_linux_ubuntu_dists_noble_InRelease','Docker','noble')]
            secret = 'Bearer SYNTHETIC_PRIVATE_DIAGNOSTIC'
            for name, origin, suite in names:
                fields = fields_for(origin, suite)
                if suite == 'noble-updates': fields['Origin'] = secret
                (base/'lists'/name).write_text(signed_text(fields))
            fake_gpgv = mock.Mock(return_value=mock.Mock(returncode=0, stdout=status_for(), stderr=''))
            captured = io.StringIO()
            with mock.patch.dict(os.environ, {'METADATA_BASE':str(base),'REPORT_DIR':str(base/'report')}), \
                 mock.patch.object(VERIFIER['subprocess'], 'run', fake_gpgv), contextlib.redirect_stderr(captured):
                with self.assertRaises(SystemExit) as caught:
                    VERIFIER['main']()
            self.assertEqual(caught.exception.code, 1)
            error = json.loads((base/'report'/'failure.json').read_text())
            self.assertEqual(error['field'], 'Origin')
            self.assertEqual(error['stage'], 'RELEASE_IDENTITY')
            self.assertEqual(error['expected'], 'Ubuntu')
            self.assertNotIn(secret, json.dumps(error) + captured.getvalue())
            self.assertIn('[REDACTED sha256=', error['observed'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
