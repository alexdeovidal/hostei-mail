# Gateway v2: laboratório de pressão de memória e parada segura

**Somente laboratório.** Nenhum código desta revisão foi implantado. Nenhum dado, conta, token, hostname ou configuração de cliente deve ser inserido no Git ou no CI.

## Hipóteses e mecanismos

Em tráfego sustentado, o gateway anterior mantém todos os MIME de dois envelopes até terminar os APPENDs e readbacks. Pools de threads recriados a cada envelope e vários FETCHs de literais em paralelo podem elevar memória anônima e fragmentação do alocador. Isso não é uma causa única comprovada; precisa ser medido sob Cgroup real, e não apenas por um ensaio curto ou RSS de uma thread.

O candidato pré-aloca exatamente cada bytearray, libera seu conteúdo somente após persistir o APPENDUID correspondente, mantém o orçamento global de readback em 32 MiB, e aplica backpressure antes do parse/APPEND quando o Cgroup 256 MiB não tem margem. O mecanismo não altera os limites de entrada, conta, IP, TLS, quota, métodos JMAP/IMAP, nem o motor. O arquivo de teste habilita explicitamente `HOSTEI_MEMORY_GUARD=true`, `MALLOC_ARENA_MAX=2`, `MALLOC_MMAP_THRESHOLD_=131072` e `MALLOC_TRIM_THRESHOLD_=131072`. `malloc_trim` só ocorre após retorno/erro do envelope e fechamento de sessões. O teste do gateway deve provar a eficácia, não inferi-la.

O novo callback `stop_requested` no scheduler é avaliado exclusivamente entre ondas finalizadas e reconciliadas, e antes de despachar reservas novas. O operador futuro deverá fornecer uma flag protegida e uma interface testada; o callback por si só não é um mecanismo de stop já implantado. Nunca interromper à força um APPEND em voo, elevar a cota de memória como atalho ou reenviar entradas pendentes.

## Gates

- Mesmo binário Community hardened e gateway versionado, dois usuários sintéticos independentes, 1,5 CPU/256 MiB, sem swap extra. Moto S3 cifrado em namespace descartável e proxy fixo adicionando 100 ms por requisição. Isso não prova disponibilidade/durabilidade B2.
- 10.240 MIME sintéticos variados em duas rodadas de 5.120 sobre o mesmo processo do gateway, cada rodada mantendo os limites do scheduler de 10.000 registros/4 GiB. Tamanhos pequenos/medianos e cauda de 2/6 MiB antes de codificação. Não há envio de correio real.
- Captura group-wide de `memory.current`, `memory.peak`, memória anônima e contadores `memory.events` antes de remover o contêiner. Gate: delta zero em max/oom/oom_kill, pico <=220 MiB, sem perda de telemetria.
- Todas as provas de MIME, tamanho, datas, flags, UIDVALIDITY/UID, multiplicidade, pastas vazias, subscrições, replay idempotente e negação de acesso fora do escopo permanecem obrigatórias.
- Injeção sintética de commit-before-ACK: APPEND real do fixture, ACK deliberadamente não persistido, reserva pendente intacta; replay proibido e contagem do mailbox inalterada. Injeção de UIDVALIDITY stale com ID interno coerente: readback deve rejeitar e não produzir segundo APPEND.
- O microbenchmark separado de alocador compara baseline, arenas+trim e candidato completo sob o mesmo Cgroup sem rede. É diagnóstico de alocação, não prova do protocolo, motor ou integração S3.

## Recuperação de falhas

Fechar a entrada externa, manter somente leitura local com escopo já autorizado, comparar os metadados fonte/ledger alvo e conferir os UIDs persistidos. Inventariar os UIDs sem ACK por multiplicidade completa, SHA, flags, data e pasta. Promover somente prova exata em uma cópia do journal, mantendo o original e o journal interrompido. Entradas não provadas continuam validation-only; mesmo inventário sem correspondência não autoriza retry. Revogar credenciais e confirmar que a porta e regras temporárias foram removidas.
