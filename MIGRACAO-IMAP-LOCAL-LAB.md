# Laboratório de envelope HTTPS com APPEND IMAP local

**Não é configuração de produção.** O runtime de homologação é o mesmo artefato
hardened do motor Community 1.3.2 fixado por SHA256 em CI. Nada deste branch
contém domínios reais, credenciais, IPs de clientes ou cópias de correspondência.

## Por que um caminho adicional?

O upload JMAP é adequado para importações pequenas, mas a quota acumulada de
blobs temporários pode limitar a migração de grandes caixas mesmo que cada
requisição respeite o máximo anunciado. Não se deve conceder unlimitedUploads
à conta normal. APPEND é uma operação normal da interface IMAP, com os mesmos
limites do motor, sem criar blobs temporários da API JMAP.

A fixture independente [52524372620](https://github.com/alexdeovidal/hostei-mail/actions/runs/52524372620)
provou 109 MiB cumulativos em quatro mensagens de 20/20/20/49 MiB, com TLS
verificado e chave temporária, sem alterar a quota global. Também provou
preservação de MIME com LF sem transformação, data, flags e keyword customizada,
duplicidade de conteúdo, leitura JMAP com o mesmo token, negativas e revogação.
Não representa teste de carga ou B2 real. O limite regular de IMAP é 50 MiB
([referência](https://stalw.art/docs/ref/object/imap/#maxRequestSize)); mensagens
acima do limite operacional conservador 50.000.000 bytes ficam pendentes,
sem truncar. A alteração desse limite exige teste e decisão separados.

## Desenho e controles

1. Reutilizar o gateway descartável já projetado: IP fonte /32, regra de
   firewall DNAT restrita, segundo filtro por peer real, TLS certificado pinado,
   container nonroot, read-only, sem privilégios, tempo máximo e rollback
   independente. Nenhum novo listener IMAP público.
2. A rota /migration/envelope é a única escrita. O gateway não permite upload
   JMAP normal, mutações de caixas ou emails, administração, SMTP ou delete.
   O token é autenticado por JMAP no motor e a mesma credencial por XOAUTH2
   no IMAP local implicit TLS, com nome de host verificado e CA/certificado
   explícito. Não usar -k ou confiar em header encaminhado.
3. O token expira e é restrito ao peer interno exclusivo e à conta aprovada:
   authenticate, imapAuthenticate, imapCapability, imapAppend, imapList,
   jmapMailboxGet, jmapEmailGet, jmapEmailQuery, jmapEmailChanges,
   jmapBlobGet. A criação de pastas/subscriptions ocorre em etapa separada
   com credencial própria. Nenhum admin/master atravessa a rede.
4. Fonte lê somente arquivos indexados, sem seguir symlink e com comparação
   stat/hash antes/depois; conteúdo nunca vira arquivo persistente no
   gateway. Envelope contém até 128 itens e 64MiB, manifest primeiro, todos
   tamanhos e hashes verificados antes de criar. Identificador de recibo HMAC
   usa chave estável privada da migração (não uma senha); diário SQLite da
   fonte impede repetir os já enviados. O destino persiste apenas metadados
   e resultados, com estados pending/verified. Manter chave de HMAC protegida
   enquanto houver delta/reconciliação.
5. Destino deriva o nome IMAP do ID de Mailbox/get da conta autenticada,
   valida delimitador, árvore e modified UTF-7; não aceita nome de pasta
   fornecido pelo cliente. APPEND literal transmite bytes sem normalização e
   registra UIDVALIDITY/UID. O runtime fixado não suporta EMAILID no FETCH:
   por isso registrar estado JMAP antes do grupo e comparar Email/changes
   depois. Exigir exatamente o número de IDs novos, sem remoções/hasMoreChanges;
   confirmar multiset de hash wire, data, pasta, tamanho e keywords. Cópias
   idênticas só podem ser associadas a IDs distintos. O lote é exclusivo por
   conta. Qualquer outra alteração que torne mapeamento ambíguo interrompe.
6. Falha de rede ou resposta ambígua conserva os recibos pending e os IDs/UIDs
   encontrados. **Não reexecutar automaticamente**. Em caso de rollback do
   canal, preservar os diários e volumes; eliminar só as credenciais efêmeras.
   Retomar somente após reconciliar os recibos com dados do destino, sem
   remover correspondência automaticamente.
7. A CI do envelope precisa passar antes de qualquer implantação. Produção:
   avaliar tamanho e disponibilidade da origem, limites de motor/B2, espaço
   para metadados e backup. Primeiro lote pequeno, verificar transferência,
   hash, flags, data, pasta, B2 e uso de recursos. Ampliar lentamente e manter
   uma operação por conta, sem duplicar. Medir taxa e estimar duração no
   ambiente real; os resultados de CI não são previsão de produção.

## Gates restantes

* Migração de todos os arquivos compatíveis, arquivos acima do limite e flags
  especiais precisam de tratamento comprobatório próprio.
* Preservação de estrutura vazia, subscriptions, aliases, identidades,
  assinaturas, contatos, calendários e Sieve; resolver exceções de senha sem
  resetar automaticamente; repetir delta e reconciliar contagens.
* Backup/restore independente escalável da produção; origem intacta e
  autoritativa até validação final. Nada de mudanças DNS/rotas antes da
  autorização e verificação final.
