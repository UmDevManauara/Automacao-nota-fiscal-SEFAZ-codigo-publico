import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
import sender


class FakeResponse:
    status_code = 200
    def __init__(self, data): self.data = data
    def json(self): return self.data


class SenderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root/'privado').mkdir()
        (self.root/'dados/documentos').mkdir(parents=True)
        self.key = Ed25519PrivateKey.generate()
        path = self.root/'privado/assinatura-envio.pem'
        path.write_bytes(self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        path.chmod(0o600)
        self.body = b'<xml/>'
        self.digest = hashlib.sha256(self.body).hexdigest()
        (self.root/'dados/documentos/a.xml').write_bytes(self.body)
        self.config = {'enabled': True, 'endpoint': sender.EXPECTED_URL, 'key_id': 'test',
                       'baseline_nsu': '000000000000010',
                       'initial_documents': [{'filename': 'a.xml', 'nsu': '000000000000001', 'sha256': self.digest}]}
        self.save_config()

    def save_config(self):
        (self.root/'privado/envio.json').write_text(json.dumps(self.config))

    def tearDown(self): self.tmp.cleanup()

    def test_signature_contract(self):
        import base64
        headers = sender.signature_headers(self.key, 'test', self.body, 123, 'a'*32)
        message = '\n'.join(['v1', 'POST', '/fiscal-receive', sender.COMPANY, 'test', '123', 'a'*32, self.digest])
        self.key.public_key().verify(base64.b64decode(headers['X-Fiscal-Signature']), message.encode())

    def test_only_confirmed_hash_acknowledged(self):
        with patch('requests.Session.post', return_value=FakeResponse({'success': True, 'sha256': 'wrong'})):
            result = sender.deliver(self.root)
        self.assertEqual(result['confirmed'], 0)
        self.assertFalse((self.root/'dados/recibos-envio.json').exists())

    def test_verified_receipt_and_no_duplicate_send(self):
        with patch('requests.Session.post', return_value=FakeResponse({'success': True, 'sha256': self.digest})) as post:
            self.assertEqual(sender.deliver(self.root)['confirmed'], 1)
            self.assertEqual(sender.deliver(self.root)['confirmed'], 0)
            self.assertEqual(post.call_count, 1)
            self.assertFalse(post.call_args.kwargs['allow_redirects'])

    def test_new_nsu_queued_but_old_backlog_not_queued(self):
        for nsu in ('000000000000009', '000000000000011'):
            (self.root/'dados/documentos'/f'{nsu}.json').write_text(json.dumps({'nsu':nsu,'sha256':nsu,'filename':nsu+'.xml'}))
        pending = sender.pending_documents(self.root, self.config, {})
        self.assertEqual(len(pending), 2)
        self.assertIn('000000000000011', [x['nsu'] for x in pending])
        self.assertNotIn('000000000000009', [x['nsu'] for x in pending])


if __name__ == '__main__': unittest.main()
