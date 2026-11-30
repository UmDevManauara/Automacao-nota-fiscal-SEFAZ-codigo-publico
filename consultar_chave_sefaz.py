"""Single read-only consChNFe query; preserve distribution cursor and no manifestations."""
import argparse
import base64
import fcntl
import gzip
import hashlib
import io
import json
import os
import re
import time
from datetime import datetime,timezone
from pathlib import Path
import xml.etree.ElementTree as ET
import requests
import collector


def run(key):
    os.umask(0o077)
    if not re.fullmatch(r'\d{44}',key) or key[20:22]!='55':raise ValueError('Invalid key')
    root=Path(__file__).resolve().parent
    with (root/'dados/coletor.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        state=json.loads((root/'dados/estado.json').read_text())
        if time.time()<state.get('next_allowed_epoch',0):
            print(json.dumps({'status':'cooldown','next_allowed_epoch':state['next_allowed_epoch']}));return
        cert,_=collector.certificate_paths(root)
        xml=('<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>'
             '<nfeDistDFeInteresse xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe">'
             '<nfeDadosMsg><distDFeInt xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.01">'
             '<tpAmb>1</tpAmb><cUFAutor>13</cUFAutor><CNPJ>'+collector.COMPANY+'</CNPJ>'
             '<consChNFe><chNFe>'+key+'</chNFe></consChNFe></distDFeInt></nfeDadosMsg>'
             '</nfeDistDFeInteresse></soap12:Body></soap12:Envelope>').encode()
        with requests.Session() as session:
            session.cert=cert
            response=session.post(collector.ENDPOINT,data=xml,headers={'Content-Type':'application/soap+xml; charset=utf-8; action="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe/nfeDistDFeInteresse"'},timeout=(10,45))
            response.raise_for_status()
        raw=response.content
        if len(raw)>12*1024*1024 or re.search(br'<!\s*(DOCTYPE|ENTITY)\b',raw,re.I):raise ValueError('Unsafe response')
        tree=ET.fromstring(raw);ret=tree.find('.//'+collector.NS+'retDistDFeInt')
        if ret is None:raise ValueError('Missing distribution reply')
        directory=root/'dados/consultas-por-chave';directory.mkdir(mode=0o700,exist_ok=True)
        stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        collector.atomic_bytes(directory/(key+'-'+stamp+'-resposta.xml'),raw)
        status=collector.value(ret,'cStat')
        # A consultation never advances or resets distNSU, but respect terminal cooldowns.
        state['next_allowed_epoch']=max(state.get('next_allowed_epoch',0),time.time()+3605)
        collector.atomic_json(root/'dados/estado.json',state)
        result={'status':status,'reason':collector.value(ret,'xMotivo'),'cursor_preserved':state['cursor'],'documents':[]}
        for packed in ret.findall('.//'+collector.NS+'docZip'):
            with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(packed.text or '',validate=True))) as stream:original=stream.read(collector.MAX_XML+1)
            doc=collector.parse_xml(original);kind=doc.tag.split('}')[-1]
            sha=hashlib.sha256(original).hexdigest();path=directory/(key+'-'+sha+'.xml')
            collector.atomic_bytes(path,original)
            item={'kind':kind,'sha256':sha,'path':str(path),'items':[]}
            if kind in ('nfeProc','procNFe','NFe'):
                inf=doc.find('.//'+collector.NS+'infNFe')
                if inf is None or inf.attrib.get('Id')!='NFe'+key or collector.value(inf.find(collector.NS+'dest'),'CNPJ')!=collector.COMPANY:raise ValueError('Identity mismatch')
                item['order_numbers']=[node.text for node in inf.findall('.//'+collector.NS+'xPed') if node.text]
                for det in inf.findall(collector.NS+'det'):
                    prod=det.find(collector.NS+'prod')
                    item['items'].append({name:collector.value(prod,tag) for name,tag in [('description','xProd'),('quantity','qCom'),('unit','uCom'),('unit_price','vUnCom'),('total','vProd'),('order','xPed')]})
                item['additional_information']=collector.value(inf,'infCpl')
            result['documents'].append(item)
        collector.atomic_json(directory/(key+'-'+stamp+'-resultado.json'),result)
        print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('key');run(parser.parse_args().key)
