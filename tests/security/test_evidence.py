"""The acceptance oracle must fail closed and never copy denied bodies into evidence."""
import json
from pathlib import Path
import tempfile
import ssl
import unittest
import httpx
from run import Lab, certificate_rejected


class EvidenceTest(unittest.TestCase):
    def test_network_failure_does_not_prove_certificate_rejection(self):
        self.assertFalse(certificate_rejected(httpx.ConnectError('connection refused')))

    def test_certificate_failure_is_recognized_through_transport_wrappers(self):
        wrapped = httpx.ConnectError('transport failure')
        wrapped.__cause__ = ssl.SSLCertVerificationError('certificate expired')
        self.assertTrue(certificate_rejected(wrapped))
    def lab(self):
        lab = Lab.__new__(Lab)
        lab.checks, lab.responses, lab.processes, lab.sensitive = [], [], [], []
        return lab

    def test_unexpected_success_fails_and_records_actual_status_without_body(self):
        lab = self.lab()
        with self.assertRaises(AssertionError):
            lab.check('excluded-recipient', httpx.Response(200, content=b'secret-corpus'), 403, 'ACCESS_DENIED')
        self.assertFalse(lab.checks[0]['passed'])
        self.assertEqual(lab.checks[0]['observed_status'], 200)
        self.assertNotIn('secret-corpus', json.dumps(lab.checks))

    def test_wrong_problem_code_is_a_failure(self):
        lab = self.lab()
        with self.assertRaises(AssertionError):
            lab.check('replay', httpx.Response(401, json={'code': 'UNAUTHENTICATED'}), 401, 'REPLAY_DETECTED')
        self.assertFalse(lab.checks[0]['passed'])

    def test_secrecy_guard_rejects_a_leaked_canary(self):
        lab = self.lab()
        with tempfile.TemporaryDirectory(prefix='us051-oracle-') as temporary:
            lab.root = Path(temporary)
            lab.sensitive = [b'private-canary']
            lab.responses = [b'error containing private-canary']
            with self.assertRaises(AssertionError):
                lab.sanitized()


if __name__ == '__main__':
    unittest.main()
