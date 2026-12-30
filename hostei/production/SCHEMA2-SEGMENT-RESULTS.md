# Resultado do laboratório de backup segmentado (30/12/2026)

**Aprovado exclusivamente com dados sintéticos e armazenamento falso local.**
Código exato [f8619b8ff02df9b8103509ca2e3add3648fadfc5](https://github.com/alexdeovidal/hostei-mail/tree/f8619b8ff02df9b8103509ca2e3add3648fadfc5),
[CI 52706756797](https://github.com/alexdeovidal/hostei-mail/actions/runs/52706756797/job/163118933868),
18/18 testes verdes (5 planejamento/resume, 5 regressões, 8 segmentação).
A imagem no manifesto do protótipo é o Hmail combinado exato aprovado pelo
[CI 52516293259](https://github.com/alexdeovidal/hostei-mail/actions/runs/52516293259);
motor hardened exato. Isso é teste de pinagem do manifesto, não novo ensaio
integrado do runtime de email com o adaptador segmentado.

| Fixture | 5.500 blobs | 10.000 blobs + item de 104 MB |
|---|---:|---:|
| Registros totais, com metadados fictícios | 5.508 | 10.009 |
| Janelas de cópia (≤600s virtuais) | 3 | 6 |
| Janelas de leitura independente (≤600s virtuais) | 2 | 4 |
| Maior duração de janela virtual | 599,813s | 599,900s |
| Tráfego virtual contabilizado | 1.735.178.547 B | 3.467.282.611 B |
| Bytes PUT contabilizados | 579.285.453 B | 1.157.382.741 B |
| Chamadas virtuais contabilizadas | 27.559 | 50.084 |
| Pico RSS do processo de teste | 52.008 KiB | 203.540 KiB |
| Tempo de parede local | 42,025s | 79,104s |
| Marcador COMPLETE global | 1 | 1 |

Latência serial **simulada** 100 ms, 8 MiB/s; tamanhos gerados entre 8 e
256 KiB representativos apenas do cenário, com item adicional de
104.151.692 bytes testado em partes. Não derivar throughput B2 destes
tempos locais. A execução aplicou RLIMIT_AS 512 MiB e confirmou
RSS do processo ≤256 MiB; não é teste de cgroup coletivo/produção.
Nenhuma credencial, servidor, mensagem ou bucket real utilizado.

Provas: crash entre PUT e ACK reabriu a mesma versão exata, hash/tamanho/
lock e segunda listagem independente idênticos; **sem segundo PUT do
payload**. Chave ausente ou versão ambígua permanece HOLD; marcador
ambíguo não é reenviado; source digest alterado, versão/lock inválidos,
corrupção, orçamento, concorrência, pin divergente e marcador prematuro
bloqueiam. A leitura de cada registro e do manifesto CMS é concluída
antes do único COMPLETE global; verificador integral posterior confirmou
closure. A restauração nativa Stalwart continua um gate distinto.

Estimativa somente para interpretar o fixture, não uma cobrança:
[preço público B2](https://www.backblaze.com/cloud-storage/pricing),
US$6,95 por TB-mês, e US$0,01/GB apenas egress acima da franquia efetiva.
Cobrar conservadoramente TODO tráfego virtual como egress, inclusive
PUT, resulta em teto ilustrativo de US$0,0215 e US$0,0428,
respectivamente, somando armazenamento de um mês. Tarifa, região,
taxas, retenção de versões, histórico e franquia mensal real precisam
ser rechecados para a instalação antes de qualquer ação. Não extrapolar
um corpus de correio real por contagem de mensagens sem contagem de
blobs/versionamento.

## Gates de produção — NÃO implantar

Ver [protocolo e limites](SCHEMA2-COMPENSATION-LAB.md). Em especial:
snapshot nativo consistente e versões preservadas durante **todas** as
janelas; non-overlap e saúde real, deadlines monotônicos e timeout por
operação; controle durável de custo/contador ancorado externamente,
custódia e processo de leitura realmente independentes; escopo do writer
e prova real B2 somente em laboratório segregado; sem ampliação de
capacidade/credencial; restore nativo e todos os dados colaborativos em
volumes isolados; nenhuma troca de MX enquanto pendente. O schema1
existente continua sendo a rotina diária operacional, com patch pin-only
separado, sem mudança de limites/schedule. O timeout de 600s nele limita
a espera do manifesto nativo; o teto de todo o serviço é da unit systemd.
Neste protótipo de compensação, 600s é deliberadamente o teto de cada
janela virtual, não uma autorização para estender a duração da unit.

Nenhum COMPLETE parcial ou resultado desta CI pode ser promovido como
backup de cliente. Nenhuma implantação foi realizada.
