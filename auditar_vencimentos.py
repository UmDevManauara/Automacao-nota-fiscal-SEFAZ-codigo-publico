"""Read-only original XML audit. No financial writes, event or collection calls."""
import hashlib,json,re
from pathlib import Path
import xml.etree.ElementTree as E
from collections import Counter

ROOT=Path('/opt/sefaz-automacao')
ns={'n':'http://www.portalfiscal.inf.br/nfe'}
def vals(tree,name):return [x.text for x in tree.findall('.//n:'+name,ns) if x.text]
def main():
    targets=json.loads((ROOT/'dados/auditoria-vencimentos-alvos.json').read_text())
    index={}
    for directory in [ROOT/'dados/documentos',ROOT/'navegador-vm/dados/xml']:
        for p in directory.glob('*.xml'):index[p.stem.split('-')[-1]]=p
    rows=[]
    for target in targets:
        p=index.get(target['hash'])
        if not p:
            rows.append(dict(target,status='original_not_local'));continue
        raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()==target['hash']
        t=E.fromstring(raw);inf=t.find('.//n:infNFe',ns)
        assert inf is not None and inf.attrib['Id']=='NFe'+target['access_key']
        texts=vals(t,'infCpl')+vals(t,'infAdFisco')+vals(t,'xTexto')
        text=' '.join(texts)
        patterns=r'.{0,70}(?:venc\w*|\d{2}/\d{2}/\d{2,4}|\d{4}-\d{2}-\d{2}|prazo|prazo.{0,8}|condi\w*.{0,15}pag|\d+\s*dias|boleto|cobran\w*).{0,90}'
        contexts=re.findall(patterns,text,re.I)
        rows.append(dict(target,status='verified',operation=vals(t,'natOp'),cfop=sorted(set(vals(t,'CFOP'))),payment_types=vals(t,'tPag'),indPag=vals(t,'indPag'),due_tags=vals(t,'dVenc'),dup_count=len(t.findall('.//n:dup',ns)),contexts=contexts))
    result={'notes':len(targets),'verified':sum(r['status']=='verified' for r in rows),'operation_counts':dict(Counter(' | '.join(r.get('operation',[])) for r in rows)),'rows':rows}
    path=ROOT/'dados/auditoria-vencimentos-resultado.json';path.write_text(json.dumps(result,ensure_ascii=False,indent=2));path.chmod(0o600)
    print(json.dumps({k:v for k,v in result.items() if k!='rows'},ensure_ascii=False))
    for r in rows:
        if r.get('contexts') or r.get('due_tags'):print(json.dumps(r,ensure_ascii=False))
if __name__=='__main__':main()
