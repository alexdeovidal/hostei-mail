# Operação diária — Hostei Mail

Este runbook complementa a homologação de restauração. Use cada instalação dedicada como unidade de isolamento. Não copie credenciais, certificados privados, mensagens, endereços de clientes, inventários reais ou arquivos de configuração de produção para o Git.

## Checklist de publicação

- Fixe a revisão e os digests das imagens que passaram no CI; verifique o artefato executado.
- Exponha o webmail exclusivamente por HTTPS com certificado confiável; encaminhe JMAP apenas nos caminhos de descoberta e sessão/API JMAP necessários. Administração e endpoints de gestão permanecem privados.
- O proxy deve alcançar apenas a rede Docker privada da instalação. Não abra portas internas de administração ou readiness à Internet.
- Para a entrega SMTP/IMAP, valide A/PTR coerentes e certificado público com SAN do hostname de correio. Somente após aprovação do operador e teste privado, publique 25, 465, 587 e 993 por meio de `compose.mail-public.example.yml`; autenticação em 587 após STARTTLS, nunca antes. Teste externamente TLS e rejeição de relay não autorizado.
- Se a resolução de DNS do contêiner webmail mantiver uma entrada negativa, use um overlay de DNS explícito aprovado para essa instalação; não altere outros serviços.
- A troca de MX de um domínio só pode acontecer após validação de login, mensagens importadas, envio/recebimento e SPF/DKIM/DMARC. Preserve o serviço e Maildir de origem e defina rollback e reconciliação delta, inclusive envio local pelo MTA antigo.

## Certificado de correio e renovação

A emissão do proxy para HTTPS não renova automaticamente o certificado utilizado pelo motor SMTP/IMAP. Use um fluxo dedicado que:

1. Selecione exclusivamente o certificado cujo nome corresponda exatamente ao hostname de correio, sem exportar certificados de outros clientes.
2. Valide SAN, validade, cadeia confiável e correspondência entre certificado e chave; compare fingerprint antes de substituir.
3. Faça substituição atômica na área privada do motor e mantenha permissões mínimas para seu usuário de execução. Nunca imprima a chave.
4. Aplique reload suportado pela versão do motor; se indisponível, agende reinicialização controlada exclusivamente deste motor e verifique TLS nos quatro listeners após atualização.
5. Falhe fechado se qualquer verificação não passar. Mantenha o certificado anterior e avise o operador.

Valide esse sincronizador com certificados fictícios e ensaio isolado antes de automatizar a renovação. Não confunda o teste inicial de TLS com o teste da renovação automática.

## Backup diário por systemd

O próprio motor agenda o checkpoint nativo; o exportador lê o checkpoint e as versões exatas dos blobs por credenciais limitadas. O ensaio integrado comprovou a exportação de 42 objetos protegidos, leitura independente, reconstrução em instalação nova isolada e conferência de MIME/anexo, datas e flags de uma mensagem fictícia. Um backup de dados reais requer nova execução e verificação independente.

Use `online_backup.py` da revisão testada e um arquivo de configuração root-only, baseado em `backup-config.example.json`. Mantenha separados o escritor do bucket de backup, o leitor de versões do bucket ativo e a custódia de recuperação. Não dê ao processo de backup permissão para administrar contas ou purgar mensagens. Retenção de 30 dias em objetos de recuperação; publicar manifesto final somente após verificações internas.

Exemplo para um checkpoint nativo às 03:00 UTC, com janela inicial de 180 segundos. Adapte os caminhos para o checkout **fixado** e configuração aprovada. Primeiro rode o mesmo comando sem `--run` (dry-run). Crie os arquivos de log com modo 0600 e propriedade root.

```ini
# /etc/systemd/system/hostei-mail-backup.service
[Unit]
Description=Hostei Mail encrypted checkpoint export
After=network-online.target docker.service
Wants=network-online.target
ConditionPathExists=/etc/hostei-mail/production/backup.json

[Service]
Type=oneshot
User=root
UMask=0077
ExecStart=/usr/bin/python3 -B /opt/hostei-mail-pinned/hostei/production/online_backup.py --config /etc/hostei-mail/production/backup.json --run
TimeoutStartSec=20min
StandardOutput=append:/etc/hostei-mail/production/daily-backup.log
StandardError=append:/etc/hostei-mail/production/daily-backup.err
NoNewPrivileges=true
```

```ini
# /etc/systemd/system/hostei-mail-backup.timer
[Unit]
Description=Export Hostei Mail checkpoint daily before 03:00 UTC

[Timer]
OnCalendar=*-*-* 02:57:30 UTC
AccuracySec=1s
RandomizedDelaySec=0
Persistent=false
Unit=hostei-mail-backup.service

[Install]
WantedBy=timers.target
```

`Persistent=false` é deliberado: não iniciar uma extração atrasada fora da janela protegida do checkpoint. Configure alerta de ausência de execução, e só retente com nova janela nativa controlada. Verifique `systemd-analyze verify`, `systemd-analyze calendar '02:57:30 UTC'`, estado active/enabled e próximo disparo. Limite e rote logs privados, preservando evidências de erro. Não considere um timer ativo prova de execução bem-sucedida.

Depois do primeiro disparo, verifique o status da unidade, manifesto novo e versões dos objetos pelo leitor independente. Leia metadados estritamente necessários; não imprima conteúdo de caixa, URLs assinadas ou credenciais. Façam ensaios periódicos de restauração isolada e verifiquem limites de disco/volume/inventário antes de ampliar o número de caixas. Confirme que configurações de recuperação incluem as overlays de DNS/portas/proxy e instruções de reemissão TLS, atualizando a referência cifrada se modificadas. Não copie o arquivo de configuração com credenciais para o Git. 
