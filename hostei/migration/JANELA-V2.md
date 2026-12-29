# Janela v2 de migração: runbook de aprovação e operação

**Homologação; não autoriza execução nem amplia acesso por si só.** Não há
host, IP, conta, token, certificado, ID de infraestrutura ou dado de cliente
neste arquivo. O operador deve preencher configuração root-only fora do Git
depois da autorização específica do titular e comprovação independente.

## Escopo e duração

* Duas contas compatíveis e previamente provisionadas por janela (não todas
  simultaneamente); um token efêmero por conta, com IP permitido exclusivo do
  peer interno do gateway, expiração absoluta e método Replace de permissões.
* Escopo mínimo a provar: authenticate, imapAuthenticate, imapCapability,
  imapAppend, imapList, imapExamine, imapFetch, jmapMailboxGet, jmapEmailQuery,
  jmapEmailGet (necessário internamente para anunciar capability Mail na sessão,
  conforme [session.rs](https://github.com/alexdeovidal/hostei-mail-server/blob/main/crates/jmap/src/api/session.rs);
  gateway bloqueia externamente o método). O token efêmero é mantido protegido
  na fonte para o HTTPS e no backend; o motor só o aceita do IP interno
  exclusivo do gateway, não do IP público nem da fonte diretamente.
  Não conceder admin, master, SELECT de escrita, STORE, COPY/MOVE/DELETE,
  EXPUNGE, Email/changes/blob/download, envio, criação de pasta via
  gateway; Email/get negado no HTTP externo apesar da capability interna ou unlimitedRequests. O gateway só recebe HTTPS do IP /32 aprovado,
  sessão/pastas/contagens JMAP e envelope v2; IMAP TLS existe apenas no
  peer interno já autorizado, não é exposto externamente.
* Até 45min de **trabalho**; não iniciar lote com menos de 240s de margem.
  Até 15min adicionais para readback/reconciliação, revogação e verificação.
  Timer independente de rollback no destino dispara no máximo em 90min,
  mesmo se Mac, fonte, gateway ou sessão do operador cair. Token/gateway
  expiram. Nunca manter acesso aberto para resolver pendência.
* Cap por janela: 10.000 mensagens ou 4GiB MIME, primeiro limite atingido.
  Piloto: 32 por conta, ≤16MiB por envelope. Após piloto, 64 por conta
  ≤30MiB; depois de mais duas ondas verificadas, 128 por conta ≤30MiB.
  Máx. 2 envelopes, 64MiB total incluindo manifesto; 8 APPEND por conta,
  máximo 4 FETCH agrupados; orçamento local ≤1.500/60s por conta, ajustar
  para menos se limite efetivo for menor ou usuário ativo.
* MIME >30MiB e ≤50MB: próxima janela **solo**, não entra em duas lanes.
  MIME >50MB: explicitamente deferido sem truncar; exige método próprio
  validado. Empty, flags T/P e verificadores de senha incompatíveis são
  exceções explícitas, nunca resetadas ou descartadas. Não mudar MX, senha,
  origem, serviço de terceiros ou motor compartilhado.

## Preparação do journal (sem alterar original)

1. Um snapshot consistente do índice e cópia SQLite do journal original,
   criada com API backup, arquivo separado mode0600, sem hard links.
   Não usar cópia de arquivo cru com WAL ativo. Preservar original modo
   somente leitura e hash/identidade para auditoria.
2. Para conta com recibos JMAP anteriores, inventário destino completo via
   EXAMINE/UID FETCH limitado, UIDVALIDITY/UIDNEXT/EXISTS antes/depois,
   metadata e SHA MIME verificados localmente; nenhum conteúdo exportado
   para conversa, Git ou ferramenta externa. Usar o adaptador `uid_inventory_lab.py`
   como contrato validado, obter revisão para versão inicial operacional.
3. Aplicar `reconcile_legacy_uid.py` à cópia, correspondência exata
   multiset por pasta/bytes/hash/date/flags e UID; manter ids antigos em
   audit. Falta, extra, duplicata não reconciliada, UIDVALIDITY alterada ou
   recibo pending: fail closed. Não sobrescrever original. Confirmar
   contagens/pastas/subscrições e preservação da multiplicidade. Só após
   conferência da cópia, selecionar a cópia v2 como journal da janela.
4. Journals/metadata/keys não entram em Git, e nenhum material real deve
   ser usado no CI. Manter diário local em armazenamento protegido.

## Ordem estrita no destino, antes de expor

1. Verificar imagem/runtime exatos, motor/container ID preservado, HTTP200,
   SMTP/IMAP normais, espaço/memória/carga, backups independentes e
   origem como autoridade. Verificar porta de migração livre.
2. Criar gateway isolado, nonroot, cap-drop ALL, no-new-privileges, filesystem
   read-only; único volume de ledger privado modo0700 e config/TLS modo0400.
   A chave TLS exclusiva/efêmera com SAN para hostname aprovado não usa
   chave TLS de produção. CA própria pinada na fonte; verificar hostname,
   peer IP e leaf SHA sem desligar TLS validation. Não publicar DNS novo.
3. Preparar rollback **antes de abertura**: arquivo root-only com ID da
   janela, exatos novos IDs de tokens, gateway, redes, regra(s)/handle(s)
   nft e DOCKER-USER, certificados/cápsulas temporários. Nada de regras
   amplas, reload global, flush ou remoção de networks/preexistentes.
   Usar timer independente, por exemplo unidade transitória systemd
   verificada com `systemd-run --on-active=90m --unit=<window-rollback> <reviewed-cleanup-script>`.
   Script específico do host foi revisado pelo operador, conhece handles/
   comments/labels exatos e revoga somente os tokens da janela antes de
   remover somente os recursos temporários. Não copiar esse comando como
   se fosse script completo. Timer deve continuar mesmo se a sessão cair.
4. Firewall destino só aceita fonte /32, porta exata, DNAT e IP/porta
   efetivamente traduzidos. Gateway também valida IP direto e não confia
   em X-Forwarded-For. Peer interno exclusivo e TLS verificado. Não editar
   firewall da origem, não ampliar regra de saída, não aumentar cota global.
5. Testar externo não autorizado (TCP negado, sem autenticar) e fonte
   aprovada (TLS pin, escopo de token exato); confirmar serviços originais.
   Somente então registrar evidência root-only de rollback armado,
   outsider negado e pin verificado. Não declarar isso sem observação real.

## Config e execução

Gateway config aceita a estrutura v2 estrita: campos anteriores source_ip,
backend_ip, backend_port, backend_host, host_header, accounts, expires, port,
imap_host, imap_port, account_usernames, imap_leaf_sha256, e novos
protocol_version=2, append_workers=8, rate_budget≤1500, work_until, drain_until.
Accounts tem exatamente 2 IDs diferentes. Config regular, root/runtime-owner
conforme container, sem permissões de grupo/outros. Tempo absoluto UTC.
Gateway recusa novo envelope após work_until; nenhuma nova escrita em
subjanela após limite. Este pacote não cria tokens, firewall nem timer.

Source config protegida, exemplo **sem valores reais**:
```json
{
  "windowId": "fixture-window-unique-id",
  "domain": "fixture.example",
  "root": "/var/vmail/fixture.example",
  "index": "/root/private/index.sqlite",
  "originalJournal": "/root/private/legacy.sqlite",
  "stagedJournal": "/root/private/v2-staged.sqlite",
  "sourceIp": "192.0.2.10",
  "peer": "198.51.100.20",
  "hostname": "mail.fixture.example",
  "port": 2443,
  "ca": "/root/private/window-ca.pem",
  "refKey": "/root/private/stable-reference.key",
  "workUntil": 0,
  "drainUntil": 0,
  "expires": 0,
  "rollbackArmedEvidence": "/root/private/window-armed.json",
  "completionEvidence": "/root/private/window-complete.json",
  "lanes": [
    {"account":"fixture-a","accountId":"aidA","tokenFile":"/root/private/a.json","boxes":{"fixture-a":"boxA"},"custom":{}},
    {"account":"fixture-b","accountId":"aidB","tokenFile":"/root/private/b.json","boxes":{"fixture-b":"boxB"},"custom":{}}
  ]
}
```
O exemplo falha de propósito até o operador definir timestamps válidos,
permissões e evidências verificadas; não representa autorização. O arquivo
`window_root_adapter.py` executado como CLI faz apenas preflight dry-run.
Função `execute(c)` é chamada pelo operador após autorização e preflight,
não automaticamente neste repositório; o processo deve ter supervisão
externa com prazo máximo da janela. Se a ligação cair no APPEND, pendente
fica pendente; nunca repetir uma escrita baseada apenas em timeout.
Durante cada onda conferir contagem por pasta vs journal; destino
sem mensagem adicional inexplicada. Observar carga/HTTP/SMTP/IMAP e novos
objetos B2 agregados, sem ler conteúdos. Qualquer divergência, erro de
TLS/limite, perda de resposta, falha de backup/carga ou incapacidade de
revogar: parar novos lotes e reconciliar.

## Fechamento obrigatório

* Parar novos APPEND e aguardar somente operações já iniciadas; reconciliar
  pendentes com APPENDUID + readback exato, ou isolar sem repetição.
* Revogar todos os tokens da janela pelo admin local já autorizado,
  comprovar que são recusados. Remover gateway e somente networks/rules
  temporários; confirmar listener ausente, porta negada de fora e fonte,
  motor ID/serviços originais intactos. Limpar cápsulas/keys/certs temporários,
  **não** apagar índice, journal, referência HMAC, receipts, fonte ou mensagens.
* Só desarmar timer após verificação independente de cleanup; se timer
  disparar, provar resultados de cada etapa. Se alguma etapa não confirmada,
  estado CLEANUP_UNCONFIRMED, não sucesso silencioso. A fonte não possui admin
  de destino e não pode inferir revogação; operador registra evidência
  root-only ao confirmar.
* Relatar mensagens/bytes realmente verificadas, pendentes e deferidas,
  contagem por conta/pasta, B2 agregado, duração/throughput observado,
  presença/ausência de cada recurso temporário. Sem promessa de prazo global.
  Nunca MX antes de migração e delta completos, backup independente/restauração,
  contatos/identidades/assinaturas/calendário/Sieve e exceções resolvidas.

Branch `hostei-imap-window-v2-lab`, commit `77519b69002c987e120ce6762b260f24642dd5f9`; [CI 52548948835](https://github.com/alexdeovidal/hostei-mail/actions/runs/52548948835) PASS completo: 1.024 MIME /124.859.416 bytes em seis ondas scheduler piloto/ramp, 9,191s no runner local, tipagem v2, todos hashes/flags/datas/pastas, zero pendentes, replay sem duplicação; testes virtuais caps exatos 10k/4GiB, prazo, falha de sibling, piloto duplo, solo/oversize e cleanup unconfirmed. Escopo reduzido HTTP, negação IMAP de mutações e revogação efetiva dos dois tokens também passaram. O adaptador root-only foi compilado e o scheduler foi executado em fixture, não houve execução ou configuração em cliente. As provas de laboratório não autorizam o primeiro uso real.
