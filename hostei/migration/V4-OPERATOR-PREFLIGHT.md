# V4 operador: preflight, janela automática, encerramento (sem cutover)

Este documento contém apenas parâmetros genéricos. Identidades, caminhos reais,
contagens de clientes, IPs, tokens, certificados, manifestos e recibos ficam
exclusivamente nos sistemas autorizados. Nenhuma execução de produção é
autorizada por este repositório.

## Proveniência e artefatos

- [V4 stress exato](https://github.com/alexdeovidal/hostei-mail/actions/runs/52581640165),
  commit `90041521f56f25141634cb20d21c9440158e82cd`, artifact ID
  `18170926515`, ZIP SHA-256
  `caa55208c453547b911c42cba69431ed10a9b2fde6917da60b8c7bddd3c8055d`.
- [TLS real loopback do mesmo cliente](https://github.com/alexdeovidal/hostei-mail/actions/runs/52582309130),
  commit `5c211b59962d4b8185e8dda098292be684e19331`.
- [Launcher persistente, revisão final source-only](https://github.com/alexdeovidal/hostei-mail/actions/runs/52583058844),
  commit `549df4a138158bb182ae298d3a034e92d9ae959f`, artifact ID
  `18171720318`, ZIP SHA-256
  `bd486a2b17653f33ebab4814adde662e0af7a37bc2ba9f41f769565c5f9e886d`.
  Este CI verificou byte-identidade do gateway, health, scheduler, envelope,
  IMAP e adapter com o stress. Use **o launcher desta revisão**, não o
  launcher anterior que colocava o marcador junto à evidência do timer.
- [Código final revisado](https://github.com/alexdeovidal/hostei-mail/tree/549df4a138158bb182ae298d3a034e92d9ae959f).
  Fixar commit, validar ZIP e SHA256SUMS de cada pacote, ou obter somente
  arquivos genéricos do commit final e confirmar cada Git blob SHA a partir de
  metadados Git autenticados. Se o ZIP não estiver acessível, não transferir
  tokens/dados para baixá-lo. Não usar branch mutável como pin.
- Motor: `sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae`;
  runtime gateway `sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76`.
  Instalar somente em ambiente/autorização apropriados; não alterar motor.
  `window_health.py` deve ser montado read-only junto ao gateway e
  `HOSTEI_WINDOW_HEALTH=true`, `HOSTEI_MEMORY_GUARD=true` são obrigatórios
  na configuração desta versão, com limite256MiB, swap256MiB, CPU1.5,
  cap-drop ALL, UID2000, no-new-privileges, filesystem read-only.

## O que a homologação comprovou

10.240 mensagens sintéticas/2.478.636.610 bytes, 46 ondas em 403,717s,
duas rodadas de caudas assimétricas 2.543+2.577 cada. Média 25,36 msg/s
sintéticas com Moto S3 atrasado100ms; não é previsão de produção.
Pico cgroup normal94.732.288B; injeção controlada de pressão após o benchmark
189.640.704B, 857 amostras, zero max/OOM/kill. STOP após duas amostras
≥160MiB impediu novo APPEND e permaneceu ativo após liberar memória.
9.975 objetos opacos no Moto, 2.408.214.612B. SHA MIME, UID/UIDVALIDITY,
flags, datas, pastas/subscrição, multiplicidade, caudas, negativas de
token/peer/API, perda deliberada de ACK e UIDVALIDITY alterado passaram.
CI source-only: cópia SQLite íntegra idêntica, WAL/journal não vazio
rejeitado, marcador em disco O_EXCL, falha de checkpoint sem próximo envio,
TLS leaf/peer/CA incorretos recusados antes de HTTP. Não é teste de
restauração do Backblaze em escala nem prova de capacidade comercial.

## Préflight explicitamente sem escrita

1. Gestão identifica exato domínio/duas caixas, autorização de escopo,
   origem/destino, horários, teto registros e bytes; nenhuma outra conta,
   senha ou DNS. Recontar snapshot índice em modo somente leitura e
   distinguir entradas novas/movidas/alteradas (mtime/inode/device,
   tamanho, chave lógica). Não substituir snapshot ou ledger anterior.
   Calcular restantes e bytes pela diferença de chaves verificadas.
   Identificar/segregar verificador incompatível, colisões,
   UTF-7/UTF-8 inválido, flags T/P, arquivos vazios, MIME >30MiB/50MB.
   Pendências anteriores não são novos candidatos.
2. Obter evidência exata de pasta/namespace/default Junk/Spam, assinaturas
   especiais, subscrições e custom flags de ambas as caixas; rodar
   `folder_fidelity_plan.plan` e `verify_readback` com metadados privados.
   Exigir `readyDryRun` e `completeFolderFidelity` e map injectivo
   de IDs/folders sem extras, mudanças ou colisões. Não renomear/fundir.
   Consultar totais destino por pasta e comparar com ledger v2 e SHA
   das recepções já verificadas conforme janela anterior; não usar total
   global como única prova. Não habilitar normal delivery antes delta.
3. Preview antes do canal: usar `bounded_plan` em cópia/consulta
   read-only com cap piloto32/16MiB por lane; cada uma deve ter seleção
   positiva. O tail de uma caixa pode ter menos de32: não se deve
   preencher artificialmente, copiar restante da outra por conta errada
   ou skip de registro por orçamento. Após piloto duplo scheduler aceita
   caudas desiguais sem mudar escopo. Se uma lane não tiver candidato,
   parar e revisar; não escalar para outra conta sem autorização.
4. Origem: postfix/dovecot ativos, RAM/disk/I/O e filas estáveis,
   index/ledger root-owned e role account original preservado.
   Fazer cópia consistente e exata do ledger anterior já fechado e
   checkpointed; não copiar WAL vivo. `PRAGMA quick_check` e SHA de
   original/cópia igual, inodes distintos, modo0600, diretório persistente
   mode0700 (não /dev/shm, /tmp, /run). Não escrever no original.
5. Destino: motor/running container ID, Hmail HTTPS, DB/index/free space,
   B2 private active BlobStore com TLS verified e cifragem, sem outra
   migração e nenhuma porta temporária aberta. Confirmar timer backup
   independente saudável e manifesto anterior; não inferir backup novo.

## Gate de capacidade B2 e backup

O [online_backup.py](https://github.com/alexdeovidal/hostei-mail/blob/hostei-operacao-segura/hostei/production/online_backup.py)
conta **todas as versões e delete markers** do prefixo ativo com
`list_object_versions`, não apenas latest, e aborta se
`inventory_limit_exceeded`. Registro de B2 ativo não é backup separado:
versão anterior, retenção COMPLIANCE, manifest-last, custódia/recovery e
restauração independente são necessários. Mesmo abaixo do teto, backup
pode falhar por tamanho, timeout, alteração do inventário (o código exige
igualdade pré/pós checkpoint/upload) ou falha de retenção.

Antes de um novo lote, ler apenas agregados e config do monitor autorizado
no host de gestão ou destino, sem fornecer acesso B2 ao gateway/fonte.
Planejar margem de crescimento concorrente e considerar versões, não só
objetos latest. Exemplo de política conservadora se teto configurado de
10.000: projeção baseline+cap de mensagens ≤9.000 (orientativa, não prova
de um único blob por MIME). Parar no primeiro agregado ≥9.000, divergência
ou perda da monitoração, em vez de elevar limite. Checar após piloto e
cada checkpoint de até512 registros ou dois minutos, com marcador
`request_window_stop.py` protegido no source runner, sem matar processos.
A janela não pode ser automatizada além da capacidade segura do backup;
não mudar config, cota, retenção ou retirar proteção para acelerar.
O gate de backup escalável e restore independente continua obrigatório
antes de cutover.

## Janela somente após autorização exata

- Criar temporário apenas pelo runbook aprovado: duas credenciais por
  conta, origem /32 exata, TLS leaf+CA independente, gateway isolado
  source-only, sem upload arbitrário, send/delete/admin/download,
  backend exclusivo e timer independente de revogação **antes** de
  abrir ingress. Confirmar outsider denied, HTTPS público saudável,
  certificado/peer e tokens de contas distintas com negativas cruzadas.
  Não elevar permissões globais nem confiar em X-Forwarded-For.
- Preflight timer `window_root_adapter.py` seco. Confirmar prazos
  source/target idênticos (workUntil e expires), tempo de drain, TTL.
  Arquivo de aprovação privado, sem segredo, exatamente:
  `{"windowId":"<id>","leafSha256":"<64hex>","caps":{"max_messages":<N>,"max_bytes":<B>}}`.
  Os caps devem refletir a autorização concreta, não os tetos do código.
  Config root-only tem journal original e staged distintos, tokenFile
  de cada conta, refKey, CA, evidência rollback e completion,
  mapa de caixas/flags. Não publicar esses caminhos/valores.
- Chamada explícita única de `execute_automated(config_path, approved_policy_path)`
  por operador, após revisão e out-of-band timer. Sem CLI default que
  efetua transferências. Manter execução supervisionada/independente da
  UI com log protegido somente agregado. Marker O_EXCL/fsync ao lado de
  ledger persistente impede relançar mesma ID. O scheduler verifica
  health e marcador em cada boundary, envia somente após reserva de
  conta/bytes, confere totais e checkpoint após wave. Não usar retry
  automático de qualquer erro, e não reiniciar a janela se processo
  interromper. Reconciliar primeiro, nova janela independente.
- Não se deve matar in-flight APPEND para obter velocidade. Parar por
  marker; gateway health rejeita novas admissões quando sticky STOP.
  Se incidente crítico/limite TTL exigir, fechar ingress e preservar
  estados pendentes para prova read-only. Operador/recovery deve continuar
  independente mesmo se UI cair.

## Encerramento

1. Esperar boundary, confirmar nenhum envio em voo; relatório
   `transferStatus` e checkpoints + SQLite receipts; ausência de novo
   pending ou estado validation-only exato. UID/UIDVALIDITY e SHA/datas/
   flags label/pasta/multiplicidade, por conta. Se ambíguo, nunca inferir
   ausência e reenviar; aplicar somente prova read-only revisada.
2. Antes de remover gateway, guardar agregados de memória max/oom/kill,
   pico normal, B2 versions/markers/bytes, tempo e taxas reais.
   Distinguir mensagens vs blobs deduplicados.
3. Motor/data/volume no mesmo ID, remover apenas gateway/network/rule
   temporários e revogar ambas as chaves; confirmar endpoint negado desde
   outsider, porta temporária sem listener, HTTPS saudável, Postfix/Dovecot
   origem ativos. Esvaziar somente material temporário revogado,
   preservar as duas bases de recibos e logs. Escrever completion
   evidence independente, não simular sucesso. Timer só parar após
   revogação comprovada; caso contrário mantê-lo armado.
4. Confirmar SHA do ledger original, integridade da cópia e totals,
   arquivo persistente do window ID. Comparar B2 agregado antes/depois.
   Atualizar plano de remaining/delta e próximos pares sem emitir chaves
   automaticamente. Não trocar MX/DNS sequer se todas as mensagens
   estiverem copiadas: solicitar autorização específica após gates de
   aliases, contatos, identidades, assinaturas, calendários, Sieve,
   flags/pastas/subs, pendências/oversize, backup/restore e delta final.
