# Checkpoint compensatório — planejamento e laboratório somente

Este branch é derivado de `hmail-backup-schema2-resume` (`4f28eb5c`), não do
script schema 1 implantado. Não contém comandos de implantação, credenciais,
dados de cliente, identificação de instalação real ou execução de tarefas de
produção. O patch separado [pin-only](https://github.com/alexdeovidal/hostei-mail/actions/runs/52703703965)
atualiza uma constante de imagem do Hmail; não altera o mecanismo nem promove
este protótipo schema 2. O protótipo tem sua própria pinagem histórica,
portanto a integração do binário/artefato corrente é um gate obrigatório.

## Por que não simplesmente repetir o serviço

O wrapper diário exige `scheduled_due` estritamente no intervalo anterior
ao checkpoint nativo diário e rejeita snapshot antigo; um serviço disparado
fora desse intervalo não comprova que o inventário de blobs pertence ao
checkpoint. Não aumentar 600s, 10 mil versões ou 32 MiB de objeto do schema 1,
não editar schedule, alterar relógio, fingir novo manifesto ou reenviar
checkpoint ambíguo. O último checkpoint verificado permanece preservado e
o atraso do backup permanece um incidente até novo fechamento verificado.

A referência [CI nativo exato 52425165016](https://github.com/alexdeovidal/hostei-mail/actions/runs/52425165016)
provou captura online de RocksDB para FileSystem, cifragem e restauração
isolada sem reboot. `Task/StoreMaintenance` com tipo backup e due único é
suportado, porém a permissão geral também cobre purga. **Não delegar
StoreMaintenance à credencial diária**, não criar token permanente, nem
acionar tarefa manual neste branch. Uma futura operação única precisará
de revisão e autorização específica da ação exata; não pode depender de
manter um segredo administrativo amplo no job.

## Protocolo proposto, ainda não implantável

1. Verificar saúde e disponibilidade, artefato/configurações fixados,
   relógio UTC e recurring schedule, lock exclusivo, nenhuma migração ou
   backup concorrente. Usar janela futura não sobreposta ao dia atual
   **e aos dias vizinhos**; reservar 180s de antecedência, limite total
   600s e apenas 420s de transferência estimada, jamais ampliar o limite
   silenciosamente. O planner conservador rejeita janelas que já começaram.
2. Confirmar captura consistente: parar admissão de mutações conflitantes
   apenas com procedimento previamente provado e autorizado, preservando
   entregas SMTP/filas; inventário de versões exatas alcançáveis fechado,
   proteção contra purge até cópia/verificação, sem copiar RocksDB ativo.
   Não usar simples comparação de dois inventários como prova de atomicidade.
   Não aceitar manifesto anterior ou novo mais de um, ID/timestamp incorreto.
3. Captura nativa fresca e independente; não alterar recurring schedule.
   Custódia dos dois certificados de recuperação distintos. Se o mecanismo
   exato de execução única não puder ser isolado, **HOLD** e próxima janela
   regular, ou pressão de escalonamento para projeto schema 2.
4. Stream de versões pinadas, sharding cifrado CMS, partes de tamanho
   limitado e journal SQLite autenticado, tentativa nova por interrupção
   segura antes de COMPLETE. Reuso de partes somente após prova independente
   de identidade+tamanho+SHA+lock cobrindo novo checkpoint por pelo menos
   30 dias; se prova curta, recopia da versão fonte sem sobrescrever a
   anterior. Não estender retenção com writer. Se incapaz de preservar versão
   fonte durante retomada, abortar sem marker, jamais reutilizar dados de
   snapshot diferente. Independência de writer, reader e custódia.
5. Marker-last, sem retry cego de PUT ambíguo: journal durável com guard
   externo impede segundo COMPLETE mesmo se o SQLite voltar ao estado
   anterior. Readback independente versão exata, tamanho, SHA, lock e
   fechamento de todos os objetos. Estado inicial apenas
   `REMOTE_CLOSURE_VERIFIED_PENDING_NATIVE_RESTORE`; sem afirmar restore
   nativo completo sem prova em volumes novos, rede isolada, dados
   sintéticos e nenhuma credencial da origem ativa.
6. Alertar falha/timeout/checksum/capacidade, preservar última cópia boa
   e original. Nunca alterar DNS/MX nem deletar source/backup parcial.

## Gate de capacidade e custo

`schema2_compensation_plan.py` é somente planejamento. Reutiliza
`schema2_capacity.estimate_first_full`; exige taxas explícitas e medidas,
20 GiB de reserva, teto extra de bytes e custo, preço de storage e de
egress informado. Assume conservadoramente **todo tráfego como tarifado**
no cálculo de teto (não contabiliza franquia/benefícios sem prova); resultado
é estimação, não fatura nem autorização. Um cenário rápido que cabe retorna
`SYNTHETIC_FITS_NOT_AUTHORIZED`, jamais READY. O estimate inclui chamadas
para cada parte, verificação independente e margem para metadados, mas
não substitui medição de snapshot, latência, CPU, disco ou egress real.

O ensaio fictício usa 5.500 blobs de descritores de 90.000 bytes para
estimativa, e **5.500 payloads artificiais de 1 KiB** para interrupção/
retomada real em fake store local e CMS real. Não converte resultados
locais em throughput B2. Já existia prova de payload sintético de 104.151.692
bytes em partes, verificação de delta com catálogo assinado, negação de
lock curto e corrupção, e ambiguidade de marker. Esta execução reaproveita
esses gates em CI, não repete clientes ou dados reais.

Próximos gates: política real que preserve versões durante snapshot,
transferência e recuperação; implementação da coordenação independente
de capture/retention/receipt, limites de CPU/RSS/egress e orçamento em
runtime; teste B2 real **somente sintético**, escopo separado e gate de
custódia; integração pin exato de imagem, teste restore multi-conta com
mailbox flags, contatos, regras e calendário. O esquema real atual
permanece inalterado até decisão explícita.

## Fase 2: segmentação em janelas, candidato de laboratório

`schema2_segment_lab.py` reutiliza as funções de captura em partes,
`Ref`, `Index`, `ShardWriter`, CMS e verificador do schema 2. A pinagem
do **protótipo** passa a ser o motor hardened exato e a imagem Hmail
combinada aprovada no [CI de imagem 52516293259](https://github.com/alexdeovidal/hostei-mail/actions/runs/52516293259);
o script diário schema 1 e seus parâmetros de produção não são alterados
por este branch. O runtime nativo com a pinagem atual ainda precisa do
ensaio integrado, não basta atualizar uma constante.

- Um inventário lógico canônico congelado (chave, versão, tamanho,
  tipo, sem duplicatas) é armazenado em SQLite 0600, ordem e digest
  vinculados ao checkpoint, instalação, pins, tamanho de parte, modo e
  horizonte. HMAC autentica registros de escrita e prova de leitura.
  Lock exclusivo impede execução simultânea por outra instância.
  Intents separados por chave física, criados O_EXCL e fsync antes de PUT,
  protegem contra réplica da mesma escrita após crash. Caso ACK perdido,
  somente descoberta de versão exata pelo leitor, uma versão, tamanho,
  SHA-256, COMPLIANCE/lock e GET hash idênticos liberam adoção; ausência,
  vários candidatos ou conteúdo divergente param sem re-PUT. Releitura
  de origem para reconstruir um item interrompido exige mesma versão e
  integridade; não deduzir conteúdo a partir de nome/ETag.
- Partições de cópia e leitura independente têm teto virtual de 600s
  e 2 GiB de tráfego cada. Reserva conservadora antes de iniciar o item
  inclui recuperação por prova exata. A capacidade global de bytes
  (incluindo PUT), requests e custo deve ser explicitamente limitada;
  contador autenticado em SQLite FULL reserva antes da operação e
  não devolve custo incerto. Pausar entre janelas se saúde falhar, manter
  origem disponível e imutável; nunca abrir segundo checkpoint concorrente.
- Uma janela sem saúde não admite nenhuma operação. Cada objeto é lido
  em partes até 32 MiB; o fake store local mede máximo de parte e RSS
  observado no CI, não memória/IO/RSS real do serviço. A latência
  e largura de banda são relógio **virtual serial** injetado, não
  velocidade medida em B2. Em produção o orçamento precisa usar
  monotonic real, timeout por request limitado ao restante, backpressure,
  health de disco/carga e CPU/RAM, token bucket e pausa automática.
- Leitor comprova todos os bytes por versão e hash antes de selar
  manifesto global. HMAC do leitor no fixture é separado do writer,
  mas ambos estão no mesmo processo de teste: **não representa custódia
  independente real**. O manifesto usa shards CMS autenticados e é relido
  pelo leitor, comparando cada registro à closure autenticada. Um único
  COMPLETE global é publicado somente após isso; marcador continua
  UPLOADED_UNVERIFIED até leitura remota própria, e o verificador integral
  do schema 2 é executado depois. Nenhum segmento publica COMPLETE.
  Se faltar proof, corrupção, lock curto, snapshot mudar, orçamento
  expirou ou writer intent de marker ficou ambíguo: HOLD. Não reenviar
  marcador. Se finalização falhar após shard selado com aleatoriedade CMS,
  preservar intent e realizar reconciliação exata independente antes de
  outra tentativa. Nenhuma exclusão/purga automatizada.
- Horizonte de teste 31 dias é exclusivamente sintético para caber no
  ensaio; política operacional deve garantir **mínimo de 30 dias a
  partir da finalização** e limitar o horizonte máximo ao término
  planejado autorizado. Pausa que exceda esse prazo não permite publicar
  cadeia vencida. Sem extensão autorizada e prova real, só recopia de
  versão de origem preservada; custo pode exceder teto e bloquear.
- A autenticação de registros prova mudança indevida dos bytes, mas
  não prova contra rollback hostil integral do ledger/contador local;
  intents externos evitam repetir PUT conhecido, ainda falta ancorar
  orçamento monotônico e recibos do leitor fora do primário. O fixture
  usa fake store com referência exata e não é uma implementação de B2 IAM.
  A leitura dos 5.500/10.000 blobs e do objeto grande de teste usa bytes
  artificiais gerados, nunca mensagens de cliente.

**Credenciais e escopo:** os nomes físicos do schema 2 seguem
`checkpoints/<installation>/<checkpoint>/data|manifest|COMPLETE.json`.
Um writer B2 já restrito ao mesmo prefixo exato de instalação, com
PUT/version/retention COMPLIANCE autorizados, poderia tecnicamente gravar
ali sem ler nem ter capacidade de excluir ou estender retenção. Mas
isso não comprova que a chave real existente possui o escopo exigido
ou autoriza uma nova rotina; o código de adapter atual de laboratório
precisa de prova por reader independente e teste real fictício em
prefixo segregado. Não usar chave ativa de blobs, não copiar credencial
de custódia para writer ou Git, não adicionar capacidade. Caso a chave
atual seja mais ampla, não considerar isso autorização. O scanner de
backup operacional deve separar formatos/partial/fixture e validar
recibo, versão, SHA e lock, sem promover marcador antigo ou incompleto.
