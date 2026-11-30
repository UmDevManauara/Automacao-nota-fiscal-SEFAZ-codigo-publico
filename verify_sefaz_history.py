"""Inventory and receipt audit only. Runs in the SEFAZ project root on Linux."""
import json
import hashlib
from pathlib import Path
import collector
import backfill_sefaz

root=Path(__file__).resolve().parent
items,summary=backfill_sefaz.inventory()
receipts=json.loads((root/'dados/recibos-envio.json').read_text())
evidence=[]
for item in items:
    tree=collector.parse_xml((root/'dados/documentos'/item['filename']).read_bytes())
    kind={'resNFe':'summary','resEvento':'event_summary','procEventoNFe':'event'}.get(tree.tag.split('}')[-1],'nfe')
    key=collector.value(tree,'chNFe')
    if not key:key=tree.find('.//'+collector.NS+'infNFe').attrib['Id'].removeprefix('NFe')
    evidence.append({'hash':item['sha256'],'key':key,'kind':kind})
missing=[e for e in evidence if e['hash'] not in receipts]
mismatches=[e for e in evidence if e['hash'] in receipts and any(receipts[e['hash']].get(k)!=e[k] for k in ('key','kind'))]
collector.atomic_json(root/'dados/manifesto-historico-auditoria.json',{'summary':summary,'evidence':evidence})
print(json.dumps({'inventory':summary,'verified_receipts':len(evidence)-len(missing)-len(mismatches),
                  'missing_receipts':len(missing),'mismatched_receipts':len(mismatches),
                  'manifest_fingerprint':hashlib.md5('\n'.join(e['hash']+':'+e['key']+':'+e['kind'] for e in sorted(evidence,key=lambda e:e['hash'])).encode()).hexdigest()}))
