# Gate de recuperação independente — laboratório descartável

**Estado: teste frio de recuperação sintética aprovado no CI, com os limites abaixo.** Não autoriza migração, uso do B2 real ou alteração de produção.

[Workflow exclusivo](.github/workflows/hostei-backup-restore.yml) (branch `hostei-homologacao-restore`) usa o motor Community compilado do commit `64f953dd8326d7115c891a177df47ca559603240`, o bootstrap oficial do ambiente de integração existente e dois Moto S3 separados. Executa apenas no runner hospedado do GitHub. Não usa credenciais de cliente, DNS, armazenamento real, VPS ou servidores externos.

## Procedimento e critérios

- Cria uma origem com volumes novos, rede e bucket exclusivos. Grava mensagem via SMTP e outra com anexo sintético de 8 MiB em Arquivo via IMAP APPEND. Compara identificadores, contagens, flags e SHA-256 de MIME e anexos.
- Para a origem para realizar snapshot frio dos volumes de configuração e metadados. Copia depois cada objeto S3 para área de backup independente, com manifesto SHA-256, tamanhos e horário UTC. Não faz cópia a quente de RocksDB.
- Reinicia a origem, envia mensagem posterior ao checkpoint e comprova que ela existe; encerra então origem e Moto e remove sua rede. A restauração não tem acesso a nenhum serviço da origem.
- Cria outro Moto, rede, ID/chave S3 **sintéticos diferentes**, nome de bucket e volumes novos. Copia só os bytes verificados, testa rejeição de objeto alterado e objeto ausente pelo manifesto, reconstitui os objetos e extrai volumes.
- Inicia nova instância usando configuração recuperada, aponta o BlobStore ao novo bucket e valida leitura real via IMAP, duas pastas e flags, igualdade de contagens e SHA-256, ausência da mensagem posterior ao checkpoint e entrega SMTP nova. Mede duração sintética, registra digest das imagens, UTC e quantidade/tamanho dos objetos.
- Limpeza final somente dos recursos descartáveis com prefixo fixo `hostei-dr-`. Backup temporário contém exclusivamente dados sintéticos e não é publicado como artefato.

## Limites explícitos

O teste é snapshot **frio**, com parada controlada; não valida backup nativo online, replicação, consistência de versionamento/cópia concorrente, RPO/RTO sob carga, B2 real nem autenticação/IAM efetiva (Moto não valida escopo de chaves). A chave S3 simulada muda, mas **não** equivale a chave criptográfica dos blobs: recuperar blobs criptografados requer a mesma chave de criptografia do ponto recuperado. A ativação de criptografia, restauração segura com chave sob custódia separada e recuperação negativa de chave errada são gates adicionais. O teste de objeto alterado/ausente é do manifesto antes de inicializar, não simulação de corrupção lida pelo IMAP. A restauração não valida contatos, identidades, Sieve, busca/reindexação, filas pendentes, rollback de MX, Webmail/JMAP visual, nem políticas de retenção e expurgo durante snapshots. Esses pontos permanecem em [MIGRACAO-VALIDACAO.md](MIGRACAO-VALIDACAO.md).

A aprovação deve ser comprovada pelo resultado e logs do workflow, não pela presença deste script. Em caso de falha, não considerar recuperação validada, e não migrar dados reais.

## Resultado observado em 28/12/2026

[CI 52373343919, job 161994958612](https://github.com/alexdeovidal/hostei-mail/actions/runs/52373343919/job/161994958612), commit 4c43922bb79415d54a61328eefac97a415ea2380. Todos os passos concluídos com sucesso. Snapshot frio UTC 2026-12-28T20:40:35Z, 3 objetos, 12.650.556 bytes. Leitura real IMAP em duas pastas, flags, hashes de MIME e anexos, mensagem posterior ausente, nova entrega SMTP e verificação negativa do manifesto aprovadas. Recuperação sintética 7,17s e execução completa do fixture 37,52s (não representam SLA). ID local do motor sha256:2e0aecd39ddbd8eab9cb60496a3577092d58b1ebf1a46eaa7bb55a10bd0ed4c9; imagem de integração sha256:1efe1488dda524e2c408d23bd300eb606bc5b966b2714a985a202c1f81e73e3d. Recursos descartáveis encerrados. Permanecem gates de criptografia, B2 real, backup online e reconciliação/migração.
