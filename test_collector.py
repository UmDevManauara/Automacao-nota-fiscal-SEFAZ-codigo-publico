import base64
import gzip
import json
import tempfile
import unittest
from pathlib import Path
import collector as c


def response(code, cursor, maximum, documents=''):
    return ('<Envelope><retDistDFeInt xmlns="http://www.portalfiscal.inf.br/nfe">'
            f'<cStat>{code}</cStat><ultNSU>{cursor}</ultNSU><maxNSU>{maximum}</maxNSU>'
            f'<loteDistDFeInt>{documents}</loteDistDFeInt></retDistDFeInt></Envelope>').encode()


def document(nsu='000000000000002', raw=b'<resNFe xmlns="http://www.portalfiscal.inf.br/nfe"/>'):
    encoded = base64.b64encode(gzip.compress(raw)).decode()
    return f'<docZip NSU="{nsu}" schema="resNFe_v1.01.xsd">{encoded}</docZip>'


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = {'cursor': '000000000000001', 'maxNSU': '000000000000002'}

    def tearDown(self):
        self.temp.cleanup()

    def test_page_and_idempotency(self):
        raw = response('138', '000000000000002', '000000000000003', document())
        c.save_page(self.root, self.state, raw, 1000)
        self.assertEqual(self.state['cursor'], '000000000000002')
        retry = {'cursor': '000000000000001'}
        c.save_page(self.root, retry, raw, 1000)
        self.assertEqual(len(list((self.root/'dados/documentos').glob('*.xml'))), 1)

    def test_partial_failure_never_advances(self):
        raw = response('138', '000000000000003', '000000000000003', document() + '<docZip NSU="000000000000003">bad!</docZip>')
        with self.assertRaises(Exception):
            c.save_page(self.root, self.state, raw, 1000)
        self.assertEqual(self.state['cursor'], '000000000000001')
        self.assertFalse((self.root/'dados/estado.json').exists())
        self.assertEqual(len(list((self.root/'dados/paginas').glob('*.xml'))), 1)

    def test_empty_and_cooldown(self):
        c.save_page(self.root, self.state, response('137', '000000000000002', '000000000000002'), 1000)
        self.assertEqual(self.state['cursor'], '000000000000002')
        self.assertGreaterEqual(self.state['next_allowed_epoch'], 4600)

    def test_656_preserves_cursor(self):
        c.save_page(self.root, self.state, response('656', '000000000000002', '000000000000002'), 1000)
        self.assertEqual(self.state['cursor'], '000000000000001')
        self.assertGreaterEqual(self.state['next_allowed_epoch'], 4600)

    def test_unsafe_xml_rejected(self):
        with self.assertRaises(ValueError):
            c.parse_xml(b'<!DOCTYPE x [<!ENTITY ext SYSTEM "file:///etc/passwd">]><x/>')

    def test_non_advancing_page_rejected(self):
        with self.assertRaises(ValueError):
            c.save_page(self.root, self.state, response('138', '000000000000001', '000000000000002', document()), 1000)
        self.assertEqual(self.state['cursor'], '000000000000001')


if __name__ == '__main__':
    unittest.main()
