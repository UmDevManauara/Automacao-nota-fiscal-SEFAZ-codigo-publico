import base64
import hashlib
import json
import tempfile
import unittest
from datetime import datetime,timedelta,timezone
from pathlib import Path
from unittest.mock import patch
import xml.etree.ElementTree as ET

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.x509.oid import NameOID
import sefaz_pipeline as p

KEY='13260100000000000000550010000000011000000011'

class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        (self.root/'dados/manifestacao').mkdir(parents=True)
        self.now=datetime.now(timezone.utc)
        self.doc={'key':KEY,'issued_at':self.now.isoformat(),'cancelled':False,'manifestation_types':[]}
        self.summary=ET.fromstring('<resNFe xmlns="'+p.N+'"><cSitNFe>1</cSitNFe><dhEmi>'+self.doc['issued_at']+'</dhEmi></resNFe>')

    def tearDown(self):
        self.temp.cleanup()

    def decision(self,doc=None,states=None,events=None):
        return p.eligible(doc or self.doc,{KEY:self.summary},{},events or {},states or {},self.now.timestamp())

    def test_only_recent_authorized_summary_is_eligible(self):
        self.assertEqual(self.decision(),'eligible')
        d=dict(self.doc,cancelled=True)
        self.assertEqual(self.decision(d),'cancelled')
        self.assertEqual(self.decision(events={KEY:{'110111'}}),'cancelled')

    def test_existing_manifestation_is_never_sent_again(self):
        for event in ['210200','210210','210220','210240']:
            self.assertEqual(self.decision(dict(self.doc,manifestation_types=[event])),'already_manifested')

    def test_ambiguous_timeout_does_not_create_duplicate(self):
        self.assertEqual(self.decision(states={KEY:{'status':'dispatch_unknown'}}),'dispatch_unknown')

    def test_ten_day_boundary(self):
        old=(self.now-timedelta(days=10)).isoformat()
        self.doc['issued_at']=old
        self.summary.find('{'+p.N+'}dhEmi').text=old
        self.assertEqual(self.decision(),'outside_science_window')

    def test_missing_or_wrong_summary_is_blocked(self):
        self.assertEqual(p.eligible(self.doc,{},set(),{},{}),'missing_authorized_summary')
        self.summary.find('{'+p.N+'}cSitNFe').text='3'
        self.assertEqual(self.decision(),'missing_authorized_summary')

    def test_invalid_issue_date_never_manifests(self):
        self.assertEqual(self.decision(dict(self.doc,issued_at=None)),'invalid_issue_date')

    def test_earlier_authorization_is_not_extended_by_issuer_clock(self):
        ET.SubElement(self.summary,'{'+p.N+'}dhRecbto').text=(self.now-timedelta(days=10)).isoformat()
        self.assertEqual(self.decision(),'outside_science_window')

    def test_full_xml_does_not_trigger_science(self):
        self.assertEqual(p.eligible(self.doc,{}, {KEY:b'xml'},{},{}),'local_full')

    def test_fiscal_signature_survives_soap_wrapping(self):
        private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'test')])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key()).serial_number(1)
              .not_valid_before(self.now-timedelta(days=1)).not_valid_after(self.now+timedelta(days=1)).sign(private,hashes.SHA256()))
        event=p.signed_event(KEY,private,cert)
        # Use independent namespace-preserving extraction from the transmitted tree.
        from lxml import etree as L
        root=L.fromstring(b'<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope"><Body>'+event+b'</Body></Envelope>')
        info=root.find('.//{'+p.N+'}infEvento')
        si=root.find('.//{'+p.D+'}SignedInfo')
        digest=root.find('.//{'+p.D+'}DigestValue').text
        self.assertEqual(digest,base64.b64encode(hashlib.sha1(p.canonical(L.tostring(info))).digest()).decode())
        signed=base64.b64decode(root.find('.//{'+p.D+'}SignatureValue').text)
        cert.public_key().verify(signed,p.canonical(L.tostring(si)),padding.PKCS1v15(),hashes.SHA1())
        self.assertEqual(info.find('{'+p.N+'}tpEvento').text,'210210')

    def test_accepted_protocol_and_original_are_durable(self):
        ret=ET.fromstring('<retEnvEvento xmlns="'+p.N+'"><cStat>128</cStat><retEvento versao="1.00"><infEvento><chNFe>'+KEY+'</chNFe><tpEvento>210210</tpEvento><nSeqEvento>1</nSeqEvento><cStat>135</cStat><nProt>123456789012345</nProt></infEvento></retEvento></retEnvEvento>')
        states={KEY:{'status':'dispatch_unknown'}}
        self.assertEqual(p.record_response(self.root,ret,{KEY:b'<evento xmlns="'+p.N.encode()+b'"/>'},states),1)
        saved=json.loads((self.root/'dados/manifestacao/estado.json').read_text())
        self.assertEqual(saved[KEY]['status'],'accepted')
        self.assertEqual(saved[KEY]['protocol'],'123456789012345')
        self.assertEqual(len(list((self.root/'dados/manifestacao/outbox').glob('*.xml'))),1)

    def test_mismatched_event_identity_is_rejected(self):
        ret=ET.fromstring('<retEnvEvento xmlns="'+p.N+'"><retEvento><infEvento><chNFe>0</chNFe></infEvento></retEvento></retEnvEvento>')
        with self.assertRaises(ValueError):p.record_response(self.root,ret,{KEY:b''},{KEY:{}})

    def test_fake_http200_receipt_does_not_remove_pending_original(self):
        p.enqueue(self.root,b'<test/>','nfe',KEY)
        response=unittest.mock.Mock()
        response.json.return_value={'success':True,'sha256':'bad','key':KEY,'kind':'nfe'}
        (self.root/'dados/envio.lock').touch()
        with patch.object(p,'credentials',return_value=({'key_id':'test'},unittest.mock.Mock())),patch.object(p.sender,'signature_headers',return_value={}),patch.object(p.requests,'post',return_value=response):
            with self.assertRaises(ValueError):p.deliver_outbox(self.root)
        self.assertFalse(list((self.root/'dados/manifestacao/outbox').glob('*.receipt')))
        self.assertEqual(len(list((self.root/'dados/manifestacao/outbox').glob('*.xml'))),1)

if __name__=='__main__':unittest.main()
