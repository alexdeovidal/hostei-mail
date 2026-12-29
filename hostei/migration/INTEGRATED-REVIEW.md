# Hostei IMAP v3 — revisão integrada de laboratório

## Evidências qualificadas, não implantação

- Gateway e primitivas de transporte byte-idênticos à revisão de stress `0ef68a5a2252e13d3e7414f52fe427e620f73796`. CI [52568647895](https://github.com/alexdeovidal/hostei-mail/actions/runs/52568647895): **10.240** MIME sintéticos, 2.482.223.880 bytes, 46 ondas, 378,826 s; gateway Cgroup 256 MiB, pico 102.432.768 bytes (97,7 MiB), 782 amostras, max/oom/oom_kill/oom_group_kill delta zero. Moto S3 cifrado com delay de 100 ms: 9.915 objetos, 2.388.635.192 bytes, duplicatas sintéticas intencionais. Provas de UIDVALIDITY/UID, SHA, flags, datas, multiplicidade, subscrições, scope e revogação; commit sintético sem persistir ACK e UIDVALIDITY stale ambos rejeitam replay sem segundo APPEND.
- Microdiagnóstico allocator [52567944368](https://github.com/alexdeovidal/hostei-mail/actions/runs/52567944368) 10.240 lifecycles: baseline 213.770.240 B; arenas+trim 100.392.960 B; candidato completo 75.083.776 B. Não equivale ao motor nem estima throughput de cliente.
- Stop operator e writer atômico [52569480509](https://github.com/alexdeovidal/hostei-mail/actions/runs/52569480509); pending UID validation-only [52570328361](https://github.com/alexdeovidal/hostei-mail/actions/runs/52570328361); folder fidelity [52562886761](https://github.com/alexdeovidal/hostei-mail/actions/runs/52562886761).

Esta revisão incorpora somente os contratos/operator adapter e harness de CI; os arquivos do gateway, guard de memória, importador, scheduler e recibos devem ter os mesmos hashes Git do stress completo. O CI integrado valida hashes e imagens, roda unitários combinados e uma integração real sintética menor com o mesmo motor/Moto, incluindo marcador de stop durante um conjunto com mensagens ainda não enviadas. **Não** declara que uma migração real tem a taxa sintética.

Imagens esperadas:
- motor Community hardened: `sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae`;
- runtime gateway Python: `sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76`.
A revisão não gera uma imagem diferente do motor. O código genérico é montado read-only no runtime exato. O artefato temporário do CI contém apenas arquivos genéricos, revisão, hashes e IDs/digests. Confirme SHA antes de usar.

## Diferenças integradas

1. `window_root_adapter.execute(c, policy_caps)` requer cap explícito da autorização daquela janela; não adota o teto global por omissão.
2. `request_window_stop.py` escreve atomicamente o marcador de janela exata, root-owned, privado, idempotente e sem sobrescrever. O scheduler observa só depois de terminar e reconciliar ambas as ondas ou antes de despachar nova reserva. Nunca mata um APPEND.
3. `pending_uid_proof.py` é validação-only, sem rede/escrita/retry: UIDACK e hashes exatos, inventário completo, multiplicidade integral; desconhecido, stale, parcial ou não provado fica unresolved.
4. `folder_fidelity_plan.py` bloqueia encoding incerto e colisões, preserva papéis special-use comprovados e distingue subscrições extras; qualquer renomeação de pasta padrão vazia é apenas proposta de dry-run e requer revisão explícita.
5. Os mecanismos de memória aprovados (pré-alocação, liberação após ACK durável, readback agregado 32 MiB, cgroup admission/trim e stop de ondas) permanecem inalterados.

## Proposta conservadora para próxima janela real — exige nova aprovação

Escolher **duas contas compatíveis e sem pendências**, com mapeamento integral de pastas/subscrições e origem somente leitura. Não incluir contas com provas pendentes, colisões ou encoding ambíguo; nunca alterar/verificar por tentativa passwords inválidos. Nenhum retry automático de pendência, mesmo se inventário exaustivo não localizar uma correspondência.

- Cap cumulativo: **2.048 novas mensagens OU 512 MiB MIME**, o primeiro limite atingido; 32+32 piloto ≤16 MiB por lane, só aumentar após comparação exata e presença em armazenamento ativo. Ondas posteriores ≤128/lane e ≤30 MiB/lane, 8 sessões por conta, reserva duas lanes ≤64 MiB, rate budget 1.500/min por conta.
- **20 min de trabalho + 10 min de drain**, timer de revogação independente **45 min**, antes de criar duas chaves. O operador deve usar o cap explícito, e nunca prolongar uma janela ou reabrir o canal automaticamente.
- Mesmos limites do gateway: **256 MiB, sem swap extra, 1,5 CPU**; `HOSTEI_MEMORY_GUARD=true`, `MALLOC_ARENA_MAX=2`, `MALLOC_MMAP_THRESHOLD_=131072`, `MALLOC_TRIM_THRESHOLD_=131072`. Fixar runtime e arquivos por checksums. Acompanhar cgroup inteiro, não só RSS de uma thread.
- Stop gracioso no boundary se memória atual ≥160 MiB sustentada (duas amostras de 1 s), qualquer novo memory.events max/oom, falta de telemetria, anomalia de UID, divergência de contagem, erro/latência do armazenamento, ou os serviços de correio degradarem. Ler cgroup de forma agregada e emitir marcador protegido pela identidade da janela. Se falha abrupta, não reiniciar gateway nem tentar de novo; encerrar ingress, preservar journal, reconciliar read-only e revogar.
- Checkpoints cumulativos 64/512/1.024/2.048 ou encerramento antecipado: source typed ledger, target count por pasta, B2 ativo agregado somente leitura, Hmail/motor/CPU/disk/cgroup. B2 ativo não é backup independente. Revisar gate de backup incremental/restore antes de corte.
- Antes de qualquer publicação de canal: timer e rollback revisados, IP de origem e destino exatos, TLS CA independente + pin de leaf, outsider negado, chaves por conta scope mínimo e TTL, nenhuma permissão global, endpoint admin privado. No final: remover gateway/firewall/rede, duas revogações verificadas, outsider negado, motor ID e saúde inalterados. Não tocar MX, origem, senhas, dados de outros domínios ou atendimento durante staging.

Uma janela conservadora bem-sucedida e sem pressão pode fundamentar uma nova proposta de escala. O teto sintético e a maior taxa de laboratório não autorizam aumento automático.
