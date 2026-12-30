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
