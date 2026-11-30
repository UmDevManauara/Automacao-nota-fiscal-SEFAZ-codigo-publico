# Automação nota fiscal SEFAZ

Coletor independente no Linux, sem n8n. Consulta o serviço oficial de Distribuição de DF-e usando o certificado A1 e preserva os XMLs originais, resumos e eventos. Não envia manifestações fiscais. O remetente para a Integração VM executa após a coleta, quando habilitado.

## Execução

- Serviço do sistema: `youmart-sefaz.service`, executado como `usuario-servico`, sem depender de sessão SSH.
- Timer: `youmart-sefaz.timer`, diariamente às **07:00 America/Manaus (11:00 UTC)**. O relógio local do servidor pode mostrar 08:00 porque está em outro fuso.
- Execuções perdidas por desligamento são recuperadas ao ligar. Uma execução em falha de rede é repetida após 15 minutos, com até três partidas por hora.
- Somente um processo por vez: lock exclusivo em `dados/coletor.lock`.
- Respeita pausa de pelo menos uma hora após fim da fila, retorno 137 ou 656; reiniciar manualmente não ignora a pausa.
- Continua do NSU salvo, sem retornar a zero. O checkpoint avança somente depois de salvar todos os documentos da página. Falhas parciais podem ser repetidas sem duplicar originais.
- O certificado é validado localmente e a conexão TLS verifica o servidor. Certificado/chave estão em `privado/`, com permissões 600, fora do versionamento.

## Arquivos

- `dados/documentos/`: XMLs originais e metadados NSU/schema/SHA-256. Resumos e eventos não contam como NF-e completas.
- `dados/paginas/`: respostas originais, preservadas antes do checkpoint, para recuperação.
- `dados/ultimas-50/`: cópias das 50 NF-e completas mais recentes disponíveis e manifest com hashes; notas novas apenas em resumo não são apresentadas como XML completo.
- `dados/estado.json`: cursor, último retorno e limite de próxima consulta.
- `dados/ultima-execucao.json` e `dados/execucoes.jsonl`: resultado da última execução e histórico, sem segredos.
- Os arquivos fiscais são privados. Assinaturas fiscais/XSD não são validados; a verificação SHA-256 comprova preservação dos bytes recebidos, não autoria fiscal.

## Operação

```sh
systemctl status youmart-sefaz.timer
systemctl list-timers youmart-sefaz.timer
journalctl -u youmart-sefaz.service --since today
sudo systemctl start youmart-sefaz.service
```

O serviço encerra depois de consultar; ficar `inactive (dead)` após saída 0 é normal. O timer deve ficar `active (waiting)`.

## Validação

`python3 -m unittest -v test_collector` testa checkpoint, idempotência, falha parcial, pausa 137/656 e XML inseguro em diretório temporário. Não grava notas sintéticas na pasta de produção.

## Próxima etapa

O coletor consulta a SEFAZ; `sender.py` envia os originais ao receptor fiscal dedicado da Integração VM, com assinatura Ed25519. A chave privada permanece somente no Linux. O remetente está configurado em ExecStartPost do serviço; habilitado após validação real do receptor. Câmeras, Docker, n8n e fluxos de energia não foram modificados.

## Entrega dos arquivos

`privado/envio.json` controla habilitacao, destino fixo, marco inicial NSU e as 50 notas da carga inicial. Documentos posteriores ao marco entram na fila automaticamente. Um envio so e confirmado quando a resposta do receptor inclui success=true e o mesmo SHA-256. Recibos ficam em dados/recibos-envio.json; falhas mantem originais e fila. Reenvio confirmado nao repete a entrega. Estado e historico em dados/ultimo-envio.json e dados/envios.jsonl.

## Integracao validada em 12/11/2026

Envio Linux para a Integracao VM habilitado. Carga inicial: 50 notas completas, 50 recibos com SHA-256 confirmado, zero falhas e zero pendentes. Banco/storage conferidos por conjunto exato de hashes e chaves. Reenvio de um original com nova assinatura: HTTP 200 e sem duplicar nota; repeticao da mesma assinatura: HTTP 409. Timer diario executa collector.py e depois sender.py, mesmo quando a coleta respeita a pausa da SEFAZ. Novos documentos apos NSU 17529 entram na fila automaticamente. Frontend nao foi publicado por este processo.


## XML completo automatico - autorizacao de 18/11/2026

O coletor original continua somente leitura. A extensao sefaz_pipeline.py registra Ciencia da Emissao (210210) autorizada para resumos elegiveis, preserva protocolos e reutiliza a distribuicao/entrega existente. Nao confirma recebimento nem executa pagamentos. Operacao, limites, acompanhamento e desligamento em README-xml-completo.md.
