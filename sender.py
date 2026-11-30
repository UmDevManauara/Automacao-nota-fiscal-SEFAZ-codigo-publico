#!/usr/bin/env python3
"""Deliver original fiscal XMLs; only acknowledge a verified cloud receipt."""
import base64
import fcntl
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path

import requests
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from collector import atomic_json, now

EXPECTED_URL = 'https://SEU-PROJETO.supabase.co/functions/v1/fiscal-receive'
COMPANY = '00000000000000'


def signature_headers(key, key_id, body, timestamp=None, nonce=None):
    digest = hashlib.sha256(body).hexdigest()
    timestamp = str(int(time.time())) if timestamp is None else str(timestamp)
    nonce = secrets.token_hex(16) if nonce is None else nonce
    message = '\n'.join(['v1', 'POST', '/fiscal-receive', COMPANY, key_id, timestamp, nonce, digest])
    signature = base64.b64encode(key.sign(message.encode('utf-8'))).decode('ascii')
    return {'Content-Type': 'application/xml', 'X-Fiscal-Key-Id': key_id,
            'X-Fiscal-Timestamp': timestamp, 'X-Fiscal-Nonce': nonce,
            'X-Fiscal-SHA256': digest, 'X-Fiscal-Signature': signature}


def pending_documents(root, config, receipts):
    queued = {}
    for item in config['initial_documents']:
        queued[item['sha256']] = item
    for path in (root/'dados/documentos').glob('*.json'):
        item = json.loads(path.read_text(encoding='utf-8'))
        if int(item['nsu']) > int(config['baseline_nsu']):
            queued[item['sha256']] = item
    return sorted((item for digest, item in queued.items() if digest not in receipts),
                  key=lambda item: (item['nsu'], item['sha256']))


def deliver(root):
    config_path = root/'privado/envio.json'
    config = json.loads(config_path.read_text(encoding='utf-8'))
    if not config.get('enabled'):
        return {'status': 'disabled', 'confirmed': 0}
    if config['endpoint'] != EXPECTED_URL:
        raise ValueError('Destino de envio inesperado')
    key_path = root/'privado/assinatura-envio.pem'
    if key_path.is_symlink() or key_path.stat().st_mode & 0o077:
        raise ValueError('Permissoes inadequadas para chave de envio')
    key = load_pem_private_key(key_path.read_bytes(), password=None)
    receipt_path = root/'dados/recibos-envio.json'
    receipts = json.loads(receipt_path.read_text()) if receipt_path.exists() else {}
    pending = pending_documents(root, config, receipts)
    result = {'started_at': now(), 'status': 'ok', 'pending_before': len(pending),
              'confirmed': 0, 'failed': 0, 'failures': []}
    with requests.Session() as session:
        for item in pending[:500]:
            filename = item['filename']
            if Path(filename).name != filename or not filename.endswith('.xml'):
                raise ValueError('Caminho de original invalido')
            path = root/'dados/documentos'/filename
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if digest != item['sha256'] or len(raw) > 5 * 1024 * 1024:
                raise ValueError('Original diverge do hash ou limite')
            try:
                response = session.post(EXPECTED_URL, data=raw,
                                        headers=signature_headers(key, config['key_id'], raw),
                                        allow_redirects=False, timeout=(10, 45))
                if response.status_code != 200:
                    raise RuntimeError('http_' + str(response.status_code))
                ack = response.json()
                if ack.get('success') is not True or ack.get('sha256') != digest:
                    raise ValueError('receipt_not_verified')
                receipt = {'confirmed_at': now(), 'sha256': digest, 'nsu': item['nsu'],
                           'key': ack.get('key'), 'kind': ack.get('kind')}
                receipts[digest] = receipt
                atomic_json(receipt_path, receipts)
                result['confirmed'] += 1
                print(json.dumps({'delivery': 'confirmed', 'nsu': item['nsu'], 'kind': ack.get('kind')}), flush=True)
            except Exception as exc:
                result['failed'] += 1
                # Never include request headers, body, key or authorization data in logs.
                code = str(exc) if isinstance(exc, RuntimeError) and str(exc).startswith('http_') else type(exc).__name__
                result['failures'].append({'nsu': item['nsu'], 'error': code})
                print(json.dumps({'delivery': 'failed', 'nsu': item['nsu'], 'error': code}), flush=True)
                if code in ('http_401', 'http_403', 'http_404', 'http_429'):
                    break
            time.sleep(.15)
    result.update(finished_at=now(), pending_after=len(pending_documents(root, config, receipts)),
                  total_receipts=len(receipts))
    if result['failed'] or result['pending_after']:
        result['status'] = 'pending'
    atomic_json(root/'dados/ultimo-envio.json', result)
    with (root/'dados/envios.jsonl').open('a', encoding='utf-8') as log:
        log.write(json.dumps(result) + '\n')
    return result


def main():
    os.umask(0o077)
    root = Path(__file__).resolve().parent
    with (root/'dados/envio.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({'status': 'already_running'}))
            return 0
        try:
            result = deliver(root)
            print(json.dumps(result), flush=True)
            return 0 if result['status'] in ('ok', 'disabled') else 1
        except Exception as exc:
            result = {'status': 'error', 'finished_at': now(), 'error_type': type(exc).__name__}
            atomic_json(root/'dados/ultimo-envio.json', result)
            print(json.dumps(result), flush=True)
            return 1


if __name__ == '__main__':
    sys.exit(main())
