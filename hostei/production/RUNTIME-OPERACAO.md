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

## Preservação da senha na migração

A documentação oficial do [Stalwart](https://www.stalw.art/docs/auth/authentication/password/) prevê a importação de verificadores existentes em formatos reconhecidos. Não presuma que o formato configurado como padrão no Dovecot seja o formato de cada usuário: obtenha apenas a classificação e a contagem agregadas por conta, sem exibir valores.

Na homologação com a imagem candidata do motor (Stalwart 1.3.2, CLI 1.0.14), a API documentada aceitou verificadores fictícios MD5-CRYPT e SHA512-CRYPT. Os dois ensaios foram feitos exclusivamente na restauração isolada com contas artificiais e senha aleatória: JMAP retornou 200 com o usuário esperado para a credencial correta e 401 para uma tentativa aleatória incorreta. A produção permaneceu ativa e os contêineres de restauração foram parados após o ensaio. Isso comprova a compatibilidade do formato, não o login de uma conta real.

Na operação real, o administrador decide entre preservar a senha, se compatível, ou definir uma nova pelo fluxo de autenticação seguro. Faça transferência estritamente vinculada à conta e ao destino autorizado, protegida por criptografia com identidade de destino verificada e sem intermediários desnecessários. Não imprima ou envie o verificador, a senha, chaves privadas, cápsulas de credenciais ou dados reais em chat, Git e logs. Não crie uma credencial administrativa abrangente para migrar uma única conta. O operador deve realizar a etapa final de credencial, e a validação posterior deve conferir somente metadados necessários, login do próprio usuário e integridade do conteúdo. Preserve a origem e o MX até completar os testes e confirmar o corte.

## CORS restrito ao webmail autorizado

Quando o webmail e o endpoint JMAP usam hosts diferentes, o navegador exige preflight CORS válido. Não habilite a política permissiva global do motor. Use middleware [Headers do Traefik](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/headers/) exclusivamente no router JMAP e discovery, com o endereço HTTPS **exato** do webmail da instalação, sem wildcard.

```yaml
http:
  middlewares:
    hostei-webmail-cors:
      headers:
        accessControlAllowOriginList:
          - https://webmail.example.com
        accessControlAllowMethods: [GET, HEAD, POST, OPTIONS]
        accessControlAllowHeaders: [Authorization, Content-Type, Accept, X-Requested-With, Cache-Control, Pragma, X-JMAP-Request-Id, If-None-Match, Range]
        accessControlAllowCredentials: true
        accessControlMaxAge: 300
        addVaryHeader: true
```

Anexe apenas ao router com host de correio **e** caminhos `/.well-known/jmap`, `/jmap`, `/jmap/`. Não abra administração ou outras rotas. Não use configuração candidata sem conferir o hostname e as regras já aprovadas. Preserve uma cópia do YAML anterior fora do diretório observado e faça substituição atômica sem reiniciar o proxy.

Em homologação real, antes da correção OPTIONS de sessão e API devolviam 204 sem ACAO. Após ajuste, discovery, sessão e API retornaram 200 no preflight para a origem autorizada, com ACAO exato; origens não autorizadas não receberam ACAO. GET de discovery 307 e sessão 200 preservaram ACAO e Vary: Origin, administração e /api continuaram indisponíveis externamente, HTTPS webmail permaneceu 200 com certificado válido e contêineres ativos. Isso valida o caminho CORS, não substitui o teste do login e da entrega de correio.

## Gate para instalação empresarial com centenas de milhares de mensagens

Não reaproveite os limites do piloto para uma operação significativamente maior. O preflight deve medir contagem de mensagens, tamanho MIME máximo, total de bytes, aliases, quotas, formatos de senha classificados e escrituras concorrentes, sem exibir verificadores. Os limites de `max_object_bytes`, upload JMAP, tamanho do blob, inventário de versões e tempo da janela de checkpoint precisam ser comprovados com carga fictícia representativa. Não ignore falhas de limite para marcar uma migração como concluída.

A cópia inicial deve ser streaming e limitada por espaço, com diário local de metadados e recibos por mensagem; não construa um arquivo temporário de todo o domínio no disco da VPS. Cada importação deve confirmar conteúdo bruto, datas, pastas, flags e multiplicidade, e reconciliar mudanças da origem antes da virada. O índice de descoberta não comprova importação; itens só podem ser considerados copiados após recibo confirmado. Preserve Maildir/aliases/quotas/origem, MX antigo e rota local até aprovação da virada. Não misture clientes empresariais que exigiram VPS exclusiva.

Para backup em escala, o algoritmo do piloto copia todas as versões mais recentes dos blobs em cada checkpoint. Isso pode multiplicar bytes e tempo por aproximadamente 30 com retenção diária de 30 dias; por exemplo, 200 GB x 30 = 6 TB, antes de versões adicionais. A alternativa a homologar é cópia protegida por versão e digest, reaproveitamento de objetos imutáveis idênticos e referências em cada manifesto diário. Toda referência precisa apontar a um VersionId exato, SHA/size verificados e retenção COMPLIANCE que cubra o último checkpoint que depende dela, estendida antes da publicação de um novo manifesto. A identidade da versão da origem, a chave de cifragem, o tenant e o digest devem fazer parte da chave de deduplicação; jamais deduplicar entre diferentes clientes. Sem confirmação independente da nova retenção, versão e SHA, o backup falha fechado. Não conceda permissão de deleção ao escritor. A leitura independente e restauração fria devem provar reutilização de objetos, perda/corrupção, alterações, rotação de chave e indisponibilidade. Este desenho incremental ainda não está homologado em produção.

Referência: [Stalwart — Backup and restore](https://stalw.art/docs/management/backup/), [Backblaze B2 Object Lock](https://help.backblaze.com/hc/en-us/articles/360052973274-Object-Lock-FAQs), [Backblaze B2 pricing](https://www.backblaze.com/cloud-storage/pricing). Estime custo com a tarifa e os volumes reais antes da contratação; não use a conta do piloto como pressuposto para outro cliente.
