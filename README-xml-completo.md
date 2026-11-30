# Recuperação automática de XML completo

Autorizada pelo usuário em 18/11/2026. A rotina `sefaz_pipeline.py` consulta a fila
assinada do Integrado e só envia **Ciência da Emissão (210210)** de notas ainda
incompletas. Nenhuma confirmação da operação, pagamento ou alteração no Geral é
executada por esta rotina.

## Operação

`youmart-sefaz-complete.timer` verifica a fila a cada 15 minutos. A distribuição por
NSU respeita o cursor existente e a pausa da SEFAZ; normalmente busca novos XMLs
aproximadamente a cada hora. O timer diário anterior continua funcionando sob os
mesmos locks. Um lote contém no máximo 20 ciências, priorizando notas próximas ao
limite conservador de dez dias. A legislação conta da autorização; a rotina usa
a mais antiga entre emissão e autorização (`dhRecbto`) disponível no resumo,
para não ampliar o prazo por diferenças de relógio do emitente.

Notas canceladas, já manifestadas, sem resumo autorizado local, com XML completo
ou fora do prazo não recebem ciência automática. XML completo já existente no
Linux é reenviado ao Integrado se a nuvem ainda indicar apenas resumo. Notas fora
do prazo permanecem listadas para recuperação por fornecedor/contabilidade/VM;
não se envia confirmação da operação para contornar o prazo.

## Evidências e falhas

- `dados/manifestacao/estado.json`: estado por chave, protocolo e retorno SEFAZ.
- `dados/manifestacao/lotes/`: solicitação assinada e resposta originais.
- `dados/manifestacao/outbox/`: originais, hash e recibo verificado do Integrado.
- `dados/manifestacao/revisao.json`: notas impedidas e motivo.
- `dados/manifestacao/acompanhamento.json`: ciências para posterior conferência
  fiscal e manifestação conclusiva, inclusive após baixar XML completo.
- `dados/manifestacao/ultima-execucao.json`: resultado operacional.

Após timeout ou queda entre o envio e a resposta, o estado `dispatch_unknown`
impede reenvio automático. Respostas já salvas são recuperadas sem novo evento.
Recibos HTTP 200 só confirmam entrega se hash, chave e tipo coincidirem.
Falha no receptor mantém o original na fila para a próxima execução.

Consultar `systemctl status youmart-sefaz-complete.timer` e
`journalctl -u youmart-sefaz-complete.service --no-pager -n 30`.
Desativar somente esta extensão:
`sudo systemctl disable --now youmart-sefaz-complete.timer`.

## Validação

`python -m unittest -v test_sefaz_pipeline test_collector test_sender`.
O teste de assinatura usa `lxml` apenas no ambiente de testes isolado; o serviço
usa bibliotecas já existentes no Python do sistema e não depende do ambiente de
testes. Fixtures e chaves de teste ficam em memória/diretórios temporários, nunca
no banco ou nas pastas de documentos de produção.
