#!/usr/bin/env python3
"""Authorized recipient awareness, durable originals and hourly distribution.

Only 210210 is supported. No receipt confirmation or financial actions.
"""
import base64
import fcntl
import hashlib
import json
import os
import re
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape
import xml.etree.ElementTree as ET

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

import collector
import sender

N = 'http://www.portalfiscal.inf.br/nfe'
D = 'http://www.w3.org/2000/09/xmldsig#'
C = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315'
W = 'http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4'
EVENT_URL = 'https://www.nfe.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx'
QUEUE_URL = sender.EXPECTED_URL.replace('/fiscal-receive', '/fiscal-manifest-queue')
MAX_EVENTS = 20


def canonical(raw):
    return ET.canonicalize(raw.decode() if isinstance(raw, bytes) else raw).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def signed_event(key, private, certificate, at=None):
    if not re.fullmatch(r'\d{44}', key) or key[20:22] != '55':
        raise ValueError('Invalid NF-e key')
    at = at or stamp()
    ident = 'ID210210' + key + '01'
    info = ('<infEvento xmlns="'+N+'" Id="'+ident+'"><cOrgao>91</cOrgao>'
            '<tpAmb>1</tpAmb><CNPJ>'+collector.COMPANY+'</CNPJ><chNFe>'+key+'</chNFe>'
            '<dhEvento>'+escape(at)+'</dhEvento><tpEvento>210210</tpEvento>'
            '<nSeqEvento>1</nSeqEvento><verEvento>1.00</verEvento>'
            '<detEvento versao="1.00"><descEvento>Ciencia da Operacao</descEvento>'
            '</detEvento></infEvento>')
    digest = base64.b64encode(hashlib.sha1(canonical(info)).digest()).decode()
    si = ('<SignedInfo xmlns="'+D+'"><CanonicalizationMethod Algorithm="'+C+'"/>'
          '<SignatureMethod Algorithm="'+D+'rsa-sha1"/><Reference URI="#'+ident+'">'
          '<Transforms><Transform Algorithm="'+D+'enveloped-signature"/>'
          '<Transform Algorithm="'+C+'"/></Transforms><DigestMethod Algorithm="'+D+'sha1"/>'
          '<DigestValue>'+digest+'</DigestValue></Reference></SignedInfo>')
    signature = private.sign(canonical(si), padding.PKCS1v15(), hashes.SHA1())
    certificate.public_key().verify(signature, canonical(si), padding.PKCS1v15(), hashes.SHA1())
    cert64 = base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode()
    event = ('<evento xmlns="'+N+'" versao="1.00">'+info+'<Signature xmlns="'+D+'">'+si+
             '<SignatureValue>'+base64.b64encode(signature).decode()+'</SignatureValue>'
             '<KeyInfo><X509Data><X509Certificate>'+cert64+'</X509Certificate></X509Data>'
             '</KeyInfo></Signature></evento>')
    # Independent serialization round-trip verification before any remote action.
    tree = ET.fromstring(event)
    assert tree.find('{'+N+'}infEvento/{'+N+'}tpEvento').text == '210210'
    return event.encode()


def credentials(root):
    config = json.loads((root/'privado/envio.json').read_text())
    if not config.get('enabled') or config['endpoint'] != sender.EXPECTED_URL:
        raise ValueError('Fiscal sender disabled or unexpected destination')
    keypath = root/'privado/assinatura-envio.pem'
    if keypath.is_symlink() or keypath.stat().st_mode & 0o077:
        raise ValueError('Unsafe signing key permissions')
    private = serialization.load_pem_private_key(keypath.read_bytes(), password=None)
    return config, private


def cloud_queue(root):
    config, private = credentials(root)
    body = b'{}'
    timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
    message = '\n'.join(['v1', 'POST', '/fiscal-manifest-queue', collector.COMPANY,
                         config['key_id'], timestamp, nonce, sha(body)])
    headers = {'Content-Type':'application/json', 'X-Fiscal-Key-Id':config['key_id'],
               'X-Fiscal-Timestamp':timestamp, 'X-Fiscal-Nonce':nonce,
               'X-Fiscal-SHA256':sha(body),
               'X-Fiscal-Signature':base64.b64encode(private.sign(message.encode())).decode()}
    response = requests.post(QUEUE_URL, data=body, headers=headers, timeout=(10,45), allow_redirects=False)
    response.raise_for_status()
    result = response.json()
    if result.get('success') is not True or result.get('company_cnpj') != collector.COMPANY:
        raise ValueError('Invalid queue identity')
    age = time.time() - datetime.fromisoformat(result['generated_at'].replace('Z','+00:00')).timestamp()
    if not -300 <= age <= 300 or not isinstance(result.get('documents'), list) or len(result['documents']) > 5000:
        raise ValueError('Stale or oversized queue')
    for d in result['documents']:
        if not re.fullmatch(r'\d{44}', d['key']) or d['key'][20:22] != '55':
            raise ValueError('Invalid queue key')
        if not isinstance(d.get('cancelled'), bool) or not isinstance(d.get('manifestation_types'), list):
            raise ValueError('Missing event status')
    collector.atomic_json(root/'dados/manifestacao/fila-cloud.json', result)
    return result['documents']


def inventory(root):
    summaries, full, events = {}, {}, {}
    for meta in (root/'dados/documentos').glob('*.json'):
        m = json.loads(meta.read_text())
        raw = meta.with_suffix('.xml').read_bytes()
        if sha(raw) != m['sha256']:
            raise ValueError('Original hash mismatch')
        tree = collector.parse_xml(raw)
        kind = tree.tag.split('}')[-1]
        key = collector.value(tree, 'chNFe')
        if kind in ('nfeProc','procNFe','NFe'):
            inf = tree.find('.//{'+N+'}infNFe')
            if inf is not None:
                if collector.value(inf.find('{'+N+'}dest'),'CNPJ') == collector.COMPANY:
                    full[inf.attrib.get('Id','').removeprefix('NFe')] = raw
        elif kind == 'resNFe':
            summaries[key] = tree
        elif kind in ('resEvento','procEventoNFe'):
            events.setdefault(key,set()).add(collector.value(tree,'tpEvento'))
    return summaries, full, events


def eligible(doc, summaries, full, events, states, now=None):
    key = doc['key']
    if doc['cancelled'] or '110111' in events.get(key,set()):
        return 'cancelled'
    if key in full:
        return 'local_full'
    if set(doc['manifestation_types']) & {'210200','210210','210220','210240'} or events.get(key,set()) & {'210200','210210','210220','210240'}:
        return 'already_manifested'
    if key in states:
        return states[key]['status']
    summary = summaries.get(key)
    if summary is None or collector.value(summary, 'cSitNFe') != '1':
        return 'missing_authorized_summary'
    try:
        issued = datetime.fromisoformat(doc['issued_at'].replace('Z','+00:00'))
        local_issued = datetime.fromisoformat(collector.value(summary,'dhEmi').replace('Z','+00:00'))
        if issued.tzinfo is None or local_issued.tzinfo is None:
            return 'invalid_issue_date'
    except (ValueError,TypeError,AttributeError,KeyError):
        return 'invalid_issue_date'
    if abs((issued-local_issued).total_seconds()) > 1:
        return 'identity_mismatch'
    # Use the earlier valid timestamp: real summaries can contain authorization
    # timestamps earlier than issuance because of issuer clock differences.
    reference=issued.timestamp()
    received=collector.value(summary,'dhRecbto')
    if received:
        try:
            authorized=datetime.fromisoformat(received.replace('Z','+00:00'))
            if authorized.tzinfo is None:
                return 'invalid_authorization_date'
            reference=min(reference,authorized.timestamp())
        except (ValueError,TypeError):
            return 'invalid_authorization_date'
    age = (now or time.time()) - reference
    if age < -300:
        return 'future_date'
    if age >= 10*86400:
        return 'outside_science_window'
    return 'eligible'


def enqueue(root, raw, kind, key):
    digest = sha(raw)
    directory = root/'dados/manifestacao/outbox'
    collector.atomic_bytes(directory/(digest+'.xml'), raw)
    collector.atomic_json(directory/(digest+'.json'), {'key':key,'kind':kind,'sha256':digest})


def deliver_outbox(root):
    config, private = credentials(root)
    sent = 0
    with (root/'dados/envio.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        for path in sorted((root/'dados/manifestacao/outbox').glob('*.json')):
            receipt = path.with_suffix('.receipt')
            if receipt.exists():
                continue
            item = json.loads(path.read_text()); raw = path.with_suffix('.xml').read_bytes()
            if sha(raw) != item['sha256']:
                raise ValueError('Outbox hash mismatch')
            response = requests.post(sender.EXPECTED_URL,data=raw,
                headers=sender.signature_headers(private,config['key_id'],raw),
                timeout=(10,45),allow_redirects=False)
            response.raise_for_status(); ack=response.json()
            if ack.get('success') is not True or ack.get('sha256') != item['sha256'] or ack.get('key') != item['key'] or ack.get('kind') != item['kind']:
                raise ValueError('Invalid fiscal receipt')
            collector.atomic_json(receipt, {'confirmed_at':stamp(),'ack':ack})
            sent += 1
    return sent


def manifest(root, docs, states):
    cert_paths, _ = collector.certificate_paths(root)
    private = serialization.load_pem_private_key(Path(cert_paths[1]).read_bytes(),password=None)
    cert = x509.load_pem_x509_certificate(Path(cert_paths[0]).read_bytes())
    events = {d['key']:signed_event(d['key'],private,cert) for d in docs[:MAX_EVENTS]}
    if not events:
        return 0
    batch_id = datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')
    directory = root/'dados/manifestacao/lotes'/batch_id
    directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    payload = b'<envEvento xmlns="'+N.encode()+b'" versao="1.00"><idLote>'+batch_id.encode()+b'</idLote>'+b''.join(events.values())+b'</envEvento>'
    body = b'<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope"><Body><nfeDadosMsg xmlns="'+W.encode()+b'">'+payload+b'</nfeDadosMsg></Body></Envelope>'
    collector.atomic_bytes(directory/'solicitacao.xml',body)
    # Mark before dispatch: a crash or ambiguous timeout never causes blind resubmission.
    for key in events:
        states[key] = {'status':'dispatch_unknown','batch':batch_id,'attempted_at':stamp()}
    collector.atomic_json(root/'dados/manifestacao/estado.json',states)
    response = requests.post(EVENT_URL,data=body,cert=cert_paths,
        headers={'Content-Type':'application/soap+xml; charset=utf-8; action="'+W+'/nfeRecepcaoEvento"'},
        timeout=(10,60),allow_redirects=False)
    collector.atomic_bytes(directory/'resposta.xml',response.content)
    response.raise_for_status()
    tree = collector.parse_xml(response.content)
    return record_response(root,tree,events,states)


def record_response(root,tree,events,states):
    returned = tree.findall('.//{'+N+'}retEvento')
    accepted = 0
    for ret in returned:
        inf = ret.find('{'+N+'}infEvento')
        key = collector.value(inf,'chNFe')
        if key not in events:
            raise ValueError('Unexpected event identity')
        if collector.value(inf,'tpEvento') != '210210' or collector.value(inf,'nSeqEvento') != '1':
            raise ValueError('Unexpected event type')
        status = collector.value(inf,'cStat')
        states[key].update(cStat=status,reason=collector.value(inf,'xMotivo'),
                           protocol=collector.value(inf,'nProt'),registered_at=collector.value(inf,'dhRegEvento'))
        if status == '135' and states[key]['protocol']:
            states[key]['status']='accepted'
            # Preserve fiscal event with the signed request and SEFAZ reply.
            ET.register_namespace('',N)
            processed = b'<procEventoNFe xmlns="'+N.encode()+b'" versao="1.00">'+events[key]+ET.tostring(ret,encoding='utf-8')+b'</procEventoNFe>'
            enqueue(root,processed,'event',key)
            accepted += 1
        elif status == '573':
            states[key]['status']='duplicate_needs_reconcile'
        elif status == '136':
            states[key]['status']='registered_unlinked'
        else:
            states[key]['status']='rejected'
        collector.atomic_json(root/'dados/manifestacao/estado.json',states)
    return accepted


def recover_responses(root, states):
    """Finish durable accepted replies after a power loss, without resending."""
    for response in sorted((root/'dados/manifestacao/lotes').glob('*/resposta.xml')):
        try:
            tree=collector.parse_xml(response.read_bytes())
            request=collector.parse_xml((response.parent/'solicitacao.xml').read_bytes())
        except (ET.ParseError,ValueError):
            continue
        events={}
        for event in request.findall('.//{'+N+'}evento'):
            key=collector.value(event,'chNFe')
            if key in states and states[key].get('batch')==response.parent.name:
                # Recover signed event bytes from the exact preserved payload;
                # avoid ElementTree namespace rewriting of fiscal signatures.
                raw=(response.parent/'solicitacao.xml').read_bytes()
                for match in re.finditer(br'<evento\b.*?</evento>',raw,re.S):
                    if ('<chNFe>'+key+'</chNFe>').encode() in match.group():
                        events[key]=match.group()
        if events:
            record_response(root,tree,events,states)


def tick(root):
    directory=root/'dados/manifestacao';directory.mkdir(exist_ok=True,mode=0o700)
    result={'started_at':stamp(),'status':'ok'}
    with (directory/'pipeline.lock').open('a') as pipeline_lock:
        fcntl.flock(pipeline_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        statepath=directory/'estado.json'
        states=json.loads(statepath.read_text()) if statepath.exists() else {}
        recover_responses(root,states)
        # Recover outbox before any new event. Existing daily timers remain valid.
        result['outbox_confirmed']=deliver_outbox(root)
        with (root/'dados/coletor.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            distribution=json.loads((root/'dados/estado.json').read_text())
            if time.time() >= distribution.get('next_allowed_epoch',0):
                result['collection']=collector.collect(root)
            else:
                result['distribution_cooldown_until']=distribution['next_allowed_epoch']
        # Standard sender has its own lock and retries failed deliveries.
        with (root/'dados/envio.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            result['delivery']=sender.deliver(root)
        docs=cloud_queue(root)
        with (root/'dados/coletor.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            summaries,full,events=inventory(root)
            statepath=directory/'estado.json'
            states=json.loads(statepath.read_text()) if statepath.exists() else {}
            decisions={d['key']:eligible(d,summaries,full,events,states) for d in docs}
            for d in docs:
                if decisions[d['key']]=='local_full':
                    enqueue(root,full[d['key']],'nfe',d['key'])
            eligible_docs=[d for d in docs if decisions[d['key']]=='eligible']
            # Oldest eligible first so near-deadline documents do not expire in queue.
            eligible_docs.sort(key=lambda d:d['issued_at'])
            distribution=json.loads((root/'dados/estado.json').read_text())
            blocked=distribution.get('last_cStat')=='656' and time.time()<distribution.get('next_allowed_epoch',0)
            result['accepted']=0 if blocked else manifest(root,eligible_docs,states)
            result['sefaz_rate_limit_pause']=blocked
            result['eligible_before']=len(eligible_docs)
            result['queue_count']=len(docs)
            result['decisions']={status:list(decisions.values()).count(status) for status in set(decisions.values())}
            collector.atomic_json(directory/'revisao.json',{'generated_at':stamp(),'documents':[dict(d,state=decisions[d['key']]) for d in docs if decisions[d['key']] not in ('eligible','local_full')]})
        result['outbox_confirmed']+=deliver_outbox(root)
        # Keep science protocols for subsequent conclusive fiscal review even
        # after the complete XML has arrived. Never confirm receipt here.
        pending=[dict(key=k,**v) for k,v in states.items() if v['status'] in ('accepted','registered_unlinked','dispatch_unknown','duplicate_needs_reconcile')]
        collector.atomic_json(directory/'acompanhamento.json',{'generated_at':stamp(),'events':pending,'note':'Ciência não é confirmação de recebimento; manifestação conclusiva depende de conferência fiscal.'})
        result['finished_at']=stamp()
        collector.atomic_json(directory/'ultima-execucao.json',result)
        return result


def main():
    os.umask(0o077)
    root=Path(__file__).resolve().parent
    try:
        print(json.dumps(tick(root),ensure_ascii=False),flush=True)
        return 0
    except BlockingIOError:
        print(json.dumps({'status':'already_running'}));return 0
    except Exception as exc:
        error={'status':'error','at':stamp(),'error_type':type(exc).__name__}
        # Do not log body, credentials or response contents.
        collector.atomic_json(root/'dados/manifestacao/ultima-execucao.json',error)
        print(json.dumps(error),flush=True);return 1


if __name__=='__main__':
    sys.exit(main())
