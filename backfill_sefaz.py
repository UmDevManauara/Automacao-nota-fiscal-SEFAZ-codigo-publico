#!/usr/bin/env python3
"""Queue available SEFAZ evidence, retaining the existing cursor and receipts."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import time
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import requests
from cryptography.hazmat.primitives.serialization import load_pem_private_key
import collector
import sender

ROOT=Path(__file__).resolve().parent


def send_one(item,config,key):
    filename=item['filename']
    if Path(filename).name!=filename or not filename.endswith('.xml'):raise ValueError('invalid_path')
    raw=(ROOT/'dados/documentos'/filename).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=item['sha256']:raise ValueError('integrity_mismatch')
    expected_tree=collector.parse_xml(raw)
    expected_kind={'resNFe':'summary','resEvento':'event_summary','procEventoNFe':'event'}.get(expected_tree.tag.split('}')[-1],'nfe')
    expected_key=collector.value(expected_tree,'chNFe')
    if not expected_key:
        inf=expected_tree.find('.//'+collector.NS+'infNFe')
        expected_key=inf.attrib['Id'].removeprefix('NFe')
    for attempt in range(4):
        try:
            response=requests.post(sender.EXPECTED_URL,data=raw,headers=sender.signature_headers(key,config['key_id'],raw),timeout=(10,60),allow_redirects=False)
            if response.status_code!=200:
                if response.status_code in (429,500,502,503,504) and attempt<3:
                    time.sleep(3*(attempt+1));continue
                raise RuntimeError('http_'+str(response.status_code))
            ack=response.json()
            if ack.get('success') is not True or ack.get('sha256')!=item['sha256'] or ack.get('key')!=expected_key or ack.get('kind')!=expected_kind:
                raise ValueError('receipt_mismatch')
            return {'confirmed_at':collector.now(),'sha256':item['sha256'],'nsu':item['nsu'],'key':ack['key'],'kind':ack['kind']}
        except requests.RequestException:
            if attempt==3:raise
            time.sleep(3*(attempt+1))


def deliver_parallel(config,status):
    key_path=ROOT/'privado/assinatura-envio.pem'
    if key_path.is_symlink() or key_path.stat().st_mode&0o077:raise ValueError('private_key_permissions')
    key=load_pem_private_key(key_path.read_bytes(),password=None)
    receipt_path=ROOT/'dados/recibos-envio.json'
    receipts=json.loads(receipt_path.read_text())
    pending=sender.pending_documents(ROOT,config,receipts)
    status.update(pending_before=len(pending),pending=len(pending),failed=0)
    for offset in range(0,len(pending),64):
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures={pool.submit(send_one,item,config,key):item for item in pending[offset:offset+64]}
            for future in as_completed(futures):
                item=futures[future]
                try:
                    receipt=future.result()
                    receipts[item['sha256']]=receipt
                    collector.atomic_json(receipt_path,receipts)
                    status.update(confirmed=status['confirmed']+1,pending=status['pending']-1)
                except Exception as exc:
                    code=str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__
                    status['failed']+=1
                    status.setdefault('failures',[]).append({'nsu':item['nsu'],'error':code})
                status['updated_at']=collector.now()
                collector.atomic_json(ROOT/'dados/historico-envio.json',status)
        status['batches']+=1
        if status['failed']:break
    status['status']='ok' if not status['pending'] and not status['failed'] else 'attention'


def inventory():
    eligible=[]; skipped=Counter(); kinds=Counter(); dates=[]; full=set(); notes=set()
    for path in sorted((ROOT/'dados/documentos').glob('*.json')):
        item=json.loads(path.read_text())
        raw=path.with_suffix('.xml').read_bytes()
        if hashlib.sha256(raw).hexdigest()!=item['sha256']:raise ValueError('integrity_mismatch')
        tree=collector.parse_xml(raw)
        kind=tree.tag.split('}')[-1]
        if kind in ('nfeProc','procNFe','NFe'):
            inf=tree.find('.//'+collector.NS+'infNFe')
            if inf is None:skipped['missing_inf']+=1;continue
            dest=inf.find(collector.NS+'dest'); ide=inf.find(collector.NS+'ide')
            if collector.value(dest,'CNPJ')!=collector.COMPANY:skipped['other_recipient']+=1;continue
            key=inf.attrib.get('Id','').removeprefix('NFe')
            date=collector.value(ide,'dhEmi') or collector.value(ide,'dEmi')
            if date:dates.append(date)
        elif kind in ('resNFe','resEvento','procEventoNFe'):
            key=collector.value(tree,'chNFe') or ''
        else:skipped['unsupported_kind']+=1;continue
        if not re.fullmatch(r'\d{44}',key) or key[20:22]!='55':skipped['other_model_or_key']+=1;continue
        if kind in ('nfeProc','procNFe','NFe'):full.add(key)
        if kind in ('nfeProc','procNFe','NFe','resNFe'):notes.add(key)
        eligible.append(item);kinds[kind]+=1
    return eligible,{'evidence':len(eligible),'kinds':dict(kinds),'skipped':dict(skipped),
                     'unique_notes':len(notes),'complete_notes':len(full),
                     'earliest_complete':min(dates) if dates else None,'latest_complete':max(dates) if dates else None}


def run(enqueue):
    os.umask(0o077)
    with (ROOT/'dados/envio.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        items,summary=inventory()
        if not enqueue:
            print(json.dumps(summary,ensure_ascii=False));return
        config_path=ROOT/'privado/envio.json'
        config=json.loads(config_path.read_text())
        if config.get('endpoint')!=sender.EXPECTED_URL or not config.get('enabled'):raise ValueError('sender_not_enabled')
        stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        collector.atomic_bytes(ROOT/'privado'/('envio-antes-historico-'+stamp+'.json'),config_path.read_bytes())
        queued={d['sha256']:d for d in config['initial_documents']}
        queued.update({d['sha256']:d for d in items})
        config['initial_documents']=list(queued.values())
        collector.atomic_json(config_path,config)
        status=dict(summary,started_at=collector.now(),status='running',batches=0,confirmed=0)
        collector.atomic_json(ROOT/'dados/historico-envio.json',status)
        deliver_parallel(config,status)
        status['finished_at']=collector.now()
        collector.atomic_json(ROOT/'dados/historico-envio.json',status)
        print(json.dumps(status,ensure_ascii=False),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--enqueue',action='store_true')
    run(parser.parse_args().enqueue)
