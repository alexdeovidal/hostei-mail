# Gate de escala do migrador (somente homologação)

Nenhuma mudança de produção ou DNS é autorizada por este documento. O canal de
migração real deve permanecer fechado até a revisão independente. Todos os
objetos do benchmark são sintéticos; nenhum nome, mensagem, senha, chave,
endereço de infraestrutura ou volume de cliente está neste repositório.

## Resultados iniciais, não SLA

Referência: CI [52542401773](https://github.com/alexdeovidal/hostei-mail/actions/runs/52542401773),
motor hardened exato `sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae`.
Armazenamento local no runner, arquivo Maildir real sintético, duas contas,
anexos base64 variados e duplicatas propositais. Tempo inclui materialização,
índice, transferência, verificação e segunda passagem de idempotência.

| Configuração | Mensagens | Bytes | Tempo (s) | msg/s |
|---|---:|---:|---:|---:|
| 2 contas × 4 APPEND, UID readback | 1.024 | 124.859.416 | 7,974 | 128,423 |
| 2 contas × 8 APPEND, UID readback | 1.024 | 124.859.416 | 6,243 | 164,031 |

Ambos os jobs passaram as verificações de hash MIME exato, data interna, flags,
UID, identificadores distintos, folders/subscrições, ledger APPENDUID,
origem sem pendentes e replay sem criação duplicada. CI
[52542592846](https://github.com/alexdeovidal/hostei-mail/actions/runs/52542592846)
também revalidou a mesma dupla de MIME idênticos ao final de cada execução,
após atividade posterior de threads. Esses resultados são **burst local**, não
taxa sustentada por conta nem métrica B2/WAN. Não extrapolar linearmente para
um domínio inteiro. O primeiro teste 10.240 mostrou limite de comandos IMAP,
portanto não atingiu a validação integral; não contar os lotes parciais como
êxito. Não alterar serviços, limites globais nem credenciais de usuários
para contornar a proteção.

## Medições posteriores com limitação de comandos e S3 sintético

* 10.240 mensagens / 1.245.655.128 bytes: 101,499 s, 100,887 msg/s no
  armazenamento local, duas contas × quatro sessões MULTIAPPEND, UID FETCH
  agrupado e budget rolante, 40 lotes por conta; zero pendentes, verificação
  de todos os itens e replay exato. [Job 162567400137](https://github.com/alexdeovidal/hostei-mail/actions/runs/52543584335/job/162567400137).
  Repetição: 102,410 s / 99,99 msg/s. **Os jobs completos ainda falharam**
  depois dos dados por uma nova prova de permissão IMAP: SELECT negado
  encerrou o socket, e o teste tentou usar o mesmo socket para EXAMINE.
  A correção usa nova sessão por comando proibido. O job posterior
  [162571383357](https://github.com/alexdeovidal/hostei-mail/actions/runs/52544740034/job/162571383357)
  passou os dados 10k **e** a lista de negativas IMAP/revogação; o job 1k 2×8
  também passou. Um teste de 1k 2×4 flagrou view selecionada obsoleta, corrigida
  com uma única repetição EXAMINE/UID FETCH somente leitura, nunca de APPEND.
  Nem todos os limites estão resolvidos. O comparativo sustentado no mesmo CI passou: 10.240 msgs / 1.245.655.128 bytes, 2×8 APPEND individual 310,280 s = 33,002/s, 2×4 MULTIAPPEND 99,719 s = 102,689/s, ambos com budget, provas exatas, negativas e revogação. Não confundir com rede S3.
* [CI 52543672951](https://github.com/alexdeovidal/hostei-mail/actions/runs/52543672951)
  completou e passou ambos os jobs do motor exato usando Moto S3 isolado,
  versionado, blob encryption AES-256-GCM e verifyAfterWrite, atraso artificial
  de 100ms na interface do Moto (netem confirmado). Nenhum B2 real acessado.
  Este é um benchmark de armazenamento ativo, **não backup independente**.

| Configuração S3 simulado | Mensagens | Bytes MIME | Tempo (s) | msg/s |
|---|---:|---:|---:|---:|
| 2 × 4, APPEND e UID readback | 1.024 | 124.859.416 | 167,286 | 6,121 |
| 2 × 8, APPEND e UID readback | 1.024 | 124.859.416 | 116,144 | 8,817 |

Ganho de aproximadamente 44% no mesmo modelo de latência artificial; o
S3 remoto é o gargalo de maior relevância. Ambos os jobs confirmaram 499
objetos latest, 61.643.906 bytes opacos, 974 e 1.030 versões respectivamente
e 0 delete markers. O fixture deliberadamente contém MIME idênticos em duas
contas, portanto o número de objetos não é o número de mensagens. As versões
extras não provam perda nem corrupção: a multiplicidade de mensagens foi
verificada pelo motor. Cada blob real pode ter latência, tamanho e política
diferentes; não prometer taxa ou prazo de produção a partir desses números. O novo [job v2 162573766031](https://github.com/alexdeovidal/hostei-mail/actions/runs/52545425093/job/162573766031) passou 1.024 mensagens no Moto com typed v2, negativas e revogação, 114,127 s = 8,972/s; 499 latest/970 versões/0 deletes. [Comparativo 4×4 vs 2×8, CI 52545845704](https://github.com/alexdeovidal/hostei-mail/actions/runs/52545845704) passou integralmente os dois jobs com v2, MESMOS 1.024 MIME/124.859.416 bytes, atraso Moto 100ms e teto agregado 64MiB. 2×8 = 115,497s / 8,866 msg/s; 4×4 = 127,648s / 8,022 msg/s, aproximadamente 9,5% menor. Ambos 499 latest/61.643.906 bytes/zero delete markers; versões 956 vs 1.009. Quatro tokens individuais revogados. Não há evidência de benefício para ampliar de duas para quatro contas neste modelo; manter duas até justificar por outra medição. A repetição com prova explícita de quinto slot e cap agregado é CI 52545971052.

## Achados e decisão técnica

* O JMAP limita concorrência de requests, e 8 downloads simultâneos por conta
  retornaram `maxConcurrentRequests`. Manter limite; não aumentar a quota.
* Um workload com Message-ID repetido em pastas diferentes provocou
  `Email/changes.destroyed`. O código do fork compõe JMAP Email ID de thread
  e documento: [email/get.rs](https://github.com/alexdeovidal/hostei-mail-server/blob/main/crates/jmap/src/email/get.rs).
  Não se pode tratar uma mudança de ID como exclusão confirmada nem ignorar
  a destruição: as primeiras tentativas corretamente pararam, pendentes.
* O método experimental estável combina conta, mailboxId, UIDVALIDITY e UID.
  A prova é EXAMINE somente leitura + UID FETCH BODY.PEEK[], tamanho, SHA-256,
  FLAGS, INTERNALDATE. O UID é por pasta e perde validade se UIDVALIDITY mudar.
  A pasta vazia, inscrição e contagem são comparadas independentemente pela
  administração/JMAP já autorizado. Não usar UID como ID JMAP.
* MULTIAPPEND está implementado no fork
  ([append.rs](https://github.com/alexdeovidal/hostei-mail-server/blob/main/crates/imap/src/op/append.rs)),
  com capability anunciada após autenticação. Testar somente em runtime exato
  e não confiar em atomicidade de erro/desconexão: o ingest pode fazer flush
  intermediário. O lote só conta com APPENDUID completo **e** readback exato.
* O limite oficial padrão da conta é 2.000 comandos IMAP/60s,
  [documentação do objeto Imap](https://stalw.art/docs/ref/object/imap/);
  no CI 10k o servidor de fato respondeu `NO [LIMIT] Too many requests`.
  Preservar limites: agrupamento de até oito mensagens/8MiB em UID FETCH
  e MULTIAPPEND; cache EXAMINE da pasta; budget rolante conservador máximo
  1.500 comandos/60s por conta, checar configuração efetiva antes do uso.
  Aguardar antes de APPEND, nunca repetir escrita ambígua. Não conceder
  unlimitedRequests. Se usuários compartilham a quota, reduzir ainda mais;
  o gateway não deve prejudicar o cliente.
* O benchmark Moto independente simula **armazenamento ativo** S3 com
  criptografia de blob AES-256-GCM e atraso artificial; o backup independente
  exige cópia de versões opacas, manifest-last, metadados/keys separados,
  retenção e restauração sob custódia distinta. Não confundir os dois.

## Próximo gate para integração segura, não deployment

1. Validar 10k total por nome de branch e run completo; se não passar, reportar
   causa e taxa menor. Fazer 100k em runner somente quando espaço/tempo
   suficientes, com distribuição de tamanhos e recuperação após falhas.
2. Validar o escopo mínimo novo EXAMINE/FETCH por conta somente no peer interno.
   Fonte não recebe IMAP direto, não muda senha, não recebe admin ou master.
   SELECT de escrita, STORE, EXPUNGE, COPY/MOVE, CREATE/DELETE e acessos a
   outra conta precisam ser rejeitados; revogação comprovada e TTL.
3. Versionar explicitamente o protocolo, preferencialmente `receiptVersion=2`,
   tipo e tupla UID; IDs com prefixo experimental `imap_` NÃO são IDs JMAP.
   O fixture v2 [CI 52545399852](https://github.com/alexdeovidal/hostei-mail/actions/runs/52545399852)
   passou: protocolo v2 explícito, tupla validada e persistida em tabela tipada
   separada com unicidade, rejeição do legado não reconciliado; nenhuma
   migração de schema real foi efetuada.
   Não reutilizar o mesmo journal como se o formato antigo fosse novo.
4. Reconciliar recibos existentes em cada conta antes de nova cópia:
   usar UID ledger quando disponível, provar a identidade por hash MIME,
   tamanho, data, flags e pasta. Para JMAP antigo, comparar multiset de MIME
   e metadata, multiplicidade inclusive duplicatas, mapear UIDVALIDITY+UID
   único por recibo, manter relação antiga para auditoria. UIDVALIDITY alterada,
   zero/múltiplas provas não resolvidas, qualquer divergência: parar sem
   repetir automaticamente. Nunca reatribuir um UID já associado. Só
   mapear duplicatas totalmente idênticas deterministicamente com contagem
   exata; preservar todos. O adaptador de reconciliação sintético
   [CI 52545756173](https://github.com/alexdeovidal/hostei-mail/actions/runs/52545756173)
   passou sobre cópia independente do journal, preserva IDs antigos em audit,
   rejeita faltantes/extras e mutações de hash/flags/data/UIDVALIDITY/conta e UID
   repetido. Ainda exige inventário UID integral, legítimo e revisado na
   execução real; não foi aplicado a nenhum journal de cliente. Delta futura precisa usar novo identificador
   tipado e validar pasta/UIDVALIDITY, nunca enviar hash `imap_` ao JMAP.
5. Somente após revisão dos testes, janela autorizada com duas contas,
   memória/CPU/I/O/tempo B2/HTTP disponibilidade monitorados; não alterar
   origem/MX nem substituir RocksDB no motor compartilhado. Backpressure
   antes de reserva de novas recepções, limitar bytes/objetos e tempo de
   cada janela, reconciliar pendentes, revogar e validar porta fechada.
6. Os limites de mensagens >50MB, backup incremental de inventários grandes,
   anexos multipart, calendários, contatos, identidades, assinaturas, alias,
   filtros e delta de flags ainda exigem gates próprios. Não cortar MX
   antes de backup/restauração independente e inventário completo.

As branches experimentais não são um artefato aprovado de produção:
`hostei-imap-throughput-lab`, `hostei-imap-multiappend-lab`,
`hostei-imap-uidreadback-lab`, `hostei-imap-s3latency-lab`.
