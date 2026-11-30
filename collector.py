#!/usr/bin/env python3
"""Read-only SEFAZ collector. No fiscal manifestations or remote ingestion."""
import argparse
import base64
import fcntl
import gzip
import hashlib
import io
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET

import requests
from cryptography import x509

NS = '{http://www.portalfiscal.inf.br/nfe}'
ENDPOINT = 'https://www1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx'
COMPANY = '00000000000000'
MAX_XML = 5 * 1024 * 1024


def now():
    return datetime.now(timezone.utc).isoformat()


def atomic_bytes(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        with temp.open('xb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def atomic_json(path, value):
    atomic_bytes(path, json.dumps(value, ensure_ascii=False, indent=2).encode('utf-8'))


def parse_xml(raw):
    if len(raw) > MAX_XML or re.search(br'<!\s*(DOCTYPE|ENTITY)\b', raw, re.I):
        raise ValueError('XML inseguro ou acima do limite')
    return ET.fromstring(raw)


def value(element, tag):
    node = element.find('.//' + NS + tag) if element is not None else None
    return node.text if node is not None else None


def save_page(root, state, raw, timestamp):
    if len(raw) > 12 * 1024 * 1024:
        raise ValueError('Pagina acima do limite')
    if re.search(br'<!\s*(DOCTYPE|ENTITY)\b', raw, re.I):
        raise ValueError('Resposta XML insegura')
    tree = ET.fromstring(raw)
    ret = tree.find('.//' + NS + 'retDistDFeInt')
    if ret is None:
        raise ValueError('Resposta sem retDistDFeInt')
    current = state['cursor']
    status = value(ret, 'cStat')
    cursor, maximum = value(ret, 'ultNSU'), value(ret, 'maxNSU')
    for number in (current, cursor, maximum):
        if number is not None and not re.fullmatch(r'\d{15}', number):
            raise ValueError('NSU invalido')
    page_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    atomic_bytes(root/'dados/paginas'/('pagina-' + current + '-' + page_id + '.xml'), raw)
    docs = ret.findall('.//' + NS + 'docZip')
    if len(docs) > 50:
        raise ValueError('Quantidade de documentos inesperada')
    total = 0
    for doc in docs:
        nsu = doc.attrib.get('NSU', '')
        if not re.fullmatch(r'\d{15}', nsu):
            raise ValueError('NSU de documento invalido')
        packed = base64.b64decode(doc.text or '', validate=True)
        with gzip.GzipFile(fileobj=io.BytesIO(packed)) as stream:
            original = stream.read(MAX_XML + 1)
        parse_xml(original)
        total += len(original)
        if total > 30 * 1024 * 1024:
            raise ValueError('Pagina descompactada acima do limite')
        digest = hashlib.sha256(original).hexdigest()
        filename = nsu + '-' + digest + '.xml'
        target = root/'dados/documentos'/filename
        if target.exists():
            if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                raise ValueError('Arquivo existente diverge do hash')
        else:
            atomic_bytes(target, original)
        atomic_json(target.with_suffix('.json'), {
            'filename': filename, 'nsu': nsu, 'schema': doc.attrib.get('schema'),
            'sha256': digest,
        })
    updated = dict(state, last_cStat=status, last_xMotivo=value(ret, 'xMotivo'),
                   consulted_at=now(), maxNSU=maximum or state.get('maxNSU'))
    if status in ('137', '138'):
        if cursor is None or maximum is None or int(cursor) < int(current) or int(cursor) > int(maximum):
            raise ValueError('Checkpoint de resposta invalido')
        if status == '138' and (not docs or int(cursor) <= int(current)):
            raise ValueError('Documentos sem avanco de checkpoint')
        updated['cursor'] = cursor
    if status in ('137', '656') or (cursor and cursor == maximum):
        updated['next_allowed_epoch'] = timestamp + 3605
    # Only advance after all originals and metadata have been durably saved.
    atomic_json(root/'dados/estado.json', updated)
    state.clear()
    state.update(updated)
    if status not in ('137', '138', '656'):
        raise RuntimeError('SEFAZ retornou cStat ' + str(status))
    return {'cStat': status, 'documentos': len(docs), 'cursor': state['cursor'],
            'maxNSU': state.get('maxNSU')}


def build_index(root, state):
    notes, kinds = {}, {}
    for meta in (root/'dados/documentos').glob('*.json'):
        item = json.loads(meta.read_text(encoding='utf-8'))
        raw = meta.with_suffix('.xml').read_bytes()
        if hashlib.sha256(raw).hexdigest() != item['sha256']:
            raise ValueError('Integridade divergente no indice')
        tree = parse_xml(raw)
        kind = tree.tag.split('}')[-1]
        kinds[kind] = kinds.get(kind, 0) + 1
        if kind not in ('nfeProc', 'NFe'):
            continue
        inf = tree.find('.//' + NS + 'infNFe')
        if inf is None:
            continue
        ide, dest = inf.find(NS + 'ide'), inf.find(NS + 'dest')
        if value(ide, 'mod') != '55' or value(dest, 'CNPJ') != COMPANY:
            continue
        key = inf.attrib.get('Id', '').removeprefix('NFe')
        if not re.fullmatch(r'\d{44}', key):
            continue
        item.update(key=key, issued_at=value(ide, 'dhEmi') or value(ide, 'dEmi') or '', kind=kind)
        old = notes.get(key)
        if old is None or (kind == 'nfeProc' and old['kind'] != 'nfeProc'):
            notes[key] = item
    latest = sorted(notes.values(), key=lambda d: (d['issued_at'], d['key']), reverse=True)[:50]
    selected = root/'dados/ultimas-50'
    selected.mkdir(exist_ok=True, mode=0o700)
    expected = set()
    for item in latest:
        filename = item['key'] + '.xml'
        expected.add(filename)
        raw = (root/'dados/documentos'/item['filename']).read_bytes()
        target = selected/filename
        if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest() != item['sha256']:
            atomic_bytes(target, raw)
    manifest = {'company_cnpj': COMPANY, 'environment': 'production', 'uf': 'AM',
                'finished_at': now(), 'ultNSU': state['cursor'], 'maxNSU': state.get('maxNSU'),
                'last_cStat': state.get('last_cStat'), 'local_collector_stopped': True,
                'linux_collector_stopped': False, 'automation_configured': True,
                'complete_notes_available': len(notes),
                'selected_count': len(latest), 'document_types': kinds, 'documents': latest}
    atomic_json(selected/'manifest.json', manifest)
    # Remove only obsolete convenience copies; original evidence is never deleted.
    for file in selected.glob('*.xml'):
        if file.name not in expected:
            file.unlink()
    return {'notas_completas': len(notes), 'selecionadas': len(latest), 'tipos': kinds}


def certificate_paths(root):
    certificate, key = root/'privado/certificado.pem', root/'privado/chave.pem'
    for path in (certificate, key):
        if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077:
            raise ValueError('Credenciais ausentes ou permissoes inadequadas')
    leaf = x509.load_pem_x509_certificate(certificate.read_bytes())
    expiry = leaf.not_valid_after.replace(tzinfo=timezone.utc)
    start = leaf.not_valid_before.replace(tzinfo=timezone.utc)
    if not start <= datetime.now(timezone.utc) < expiry:
        raise ValueError('Certificado fora da validade')
    return (str(certificate), str(key)), expiry.isoformat()


def collect(root, check_only=False, max_pages=70):
    cert, expiry = certificate_paths(root)
    state = json.loads((root/'dados/estado.json').read_text(encoding='utf-8'))
    if not re.fullmatch(r'\d{15}', state.get('cursor', '')):
        raise ValueError('Checkpoint inicial ausente ou invalido; nao reiniciar do zero')
    result = {'started_at': now(), 'mode': 'connection-check' if check_only else 'distribution',
              'cursor_before': state['cursor'], 'certificate_expires_at': expiry,
              'pages': 0, 'received_documents': 0}
    with requests.Session() as session:
        session.cert = cert
        # Side-effect-free certificate-authenticated HTTPS check, even during cooldown.
        reply = session.get(ENDPOINT + '?WSDL', timeout=(10, 30))
        reply.raise_for_status()
        if b'definitions' not in reply.content:
            raise ValueError('Resposta HTTPS nao corresponde ao WSDL')
        result['connection_http'] = reply.status_code
        if check_only:
            result['status'] = 'connection_ok'
        elif state.get('next_allowed_epoch', 0) > time.time():
            result.update(status='cooldown', next_allowed_epoch=state['next_allowed_epoch'])
        else:
            for _ in range(max_pages):
                cursor = state['cursor']
                body = ('<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>'
                        '<nfeDistDFeInteresse xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe">'
                        '<nfeDadosMsg><distDFeInt xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.01">'
                        '<tpAmb>1</tpAmb><cUFAutor>13</cUFAutor><CNPJ>' + COMPANY + '</CNPJ>'
                        '<distNSU><ultNSU>' + cursor + '</ultNSU></distNSU></distDFeInt></nfeDadosMsg>'
                        '</nfeDistDFeInteresse></soap12:Body></soap12:Envelope>').encode()
                reply = session.post(ENDPOINT, data=body, headers={
                    'Content-Type': 'application/soap+xml; charset=utf-8; action="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe/nfeDistDFeInteresse"',
                }, timeout=(10, 45))
                reply.raise_for_status()
                page = save_page(root, state, reply.content, time.time())
                print(json.dumps({'page': page}), flush=True)
                result['pages'] += 1
                result['received_documents'] += page['documentos']
                result['last_cStat'] = page['cStat']
                if page['cStat'] != '138' or state['cursor'] == state['maxNSU']:
                    break
                time.sleep(.3)
            result['status'] = 'rate_limited' if state.get('last_cStat') == '656' else 'ok'
    result.update(build_index(root, state))
    result.update(finished_at=now(), cursor_after=state['cursor'], maxNSU=state.get('maxNSU'),
                  backlog=state['cursor'] != state.get('maxNSU'))
    atomic_json(root/'dados/ultima-execucao.json', result)
    with (root/'dados/execucoes.jsonl').open('a', encoding='utf-8') as log:
        log.write(json.dumps(result, ensure_ascii=False) + '\n')
        log.flush()
        os.fsync(log.fileno())
    return result


def main():
    os.umask(0o077)
    args = argparse.ArgumentParser()
    args.add_argument('--check-connection', action='store_true')
    options = args.parse_args()
    root = Path(__file__).resolve().parent
    (root/'dados').mkdir(exist_ok=True, mode=0o700)
    with (root/'dados/coletor.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({'status': 'already_running'}))
            return 0
        try:
            print(json.dumps(collect(root, options.check_connection), ensure_ascii=False), flush=True)
            return 0
        except Exception as exc:
            # No credentials, response bodies or authorization headers in logs.
            error = {'status': 'error', 'finished_at': now(), 'error_type': type(exc).__name__}
            atomic_json(root/'dados/ultima-execucao.json', error)
            with (root/'dados/execucoes.jsonl').open('a', encoding='utf-8') as log:
                log.write(json.dumps(error) + '\n')
            print(json.dumps(error), flush=True)
            return 1


if __name__ == '__main__':
    sys.exit(main())
