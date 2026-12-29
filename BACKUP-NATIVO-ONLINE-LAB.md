# Backup nativo online — fonte e ensaio do Community fixado

A fonte exata do motor [64f953dd8326d7115c891a177df47ca559603240](https://github.com/alexdeovidal/hostei-mail-server/tree/64f953dd8326d7115c891a177df47ca559603240), compilada sem Enterprise, demonstra:

- [TaskStoreMaintenanceType::Backup](https://github.com/alexdeovidal/hostei-mail-server/blob/64f953dd8326d7115c891a177df47ca559603240/crates/services/src/task_manager/tasks/maintenance.rs): busca singleton DataRetention, chave backup_encryption_key no keyring e executa store.backup; esse braço não é condicionado a feature enterprise.
- [RocksDB backup](https://github.com/alexdeovidal/hostei-mail-server/blob/64f953dd8326d7115c891a177df47ca559603240/crates/store/src/backend/rocksdb/backup.rs): cria checkpoint via rocksdb::checkpoint::Checkpoint, lista arquivos do checkpoint (não o DB ativo) e escreve arquivo nativo, remove checkpoint após sucesso. Restauração com volume vazio por padrão, não usar --force.
- [Store backup dispatch](https://github.com/alexdeovidal/hostei-mail-server/blob/64f953dd8326d7115c891a177df47ca559603240/crates/store/src/backup/mod.rs): suporte RocksDB/SQLite condicionado aos respectivos backends; Community rocks+s3 inclui RocksDB.
- [Archive writer/reader](https://github.com/alexdeovidal/hostei-mail-server/blob/64f953dd8326d7115c891a177df47ca559603240/crates/store/src/backup/archive.rs): manifest.json, chunks, hashes, fingerprint da chave, validação de chave/dados; destino FileSystem/S3 e marcador final. A restauração é local.
- [CLI do binário](https://github.com/alexdeovidal/hostei-mail-server/blob/64f953dd8326d7115c891a177df47ca559603240/crates/common/src/manager/boot.rs): --config, --restore-backup, --backup-name, --backup-key-file, RestoreMode::RequireEmpty; --force substitui base, portanto proibido no procedimento comum.

[CI 52424858882](https://github.com/alexdeovidal/hostei-mail/actions/runs/52424858882) executa a imagem hardened exata já verificada do artifact 18101322540, sem compilar motor. Bootstrap externo, duas chaves AES aleatórias distintas geradas apenas no CI (blob e backup), S3 Moto fictício, backup FileSystem online via tarefa StoreMaintenance, manifesto cifrado, confirmação de PID do servidor inalterado e GET autenticado durante checkpoint. Depois do checkpoint, copia bytes opacos S3 de forma **separada**, introduz mensagem pós-checkpoint; para e remove origem de laboratório; testa chave incorreta e chunk alterado em volumes novos; restaura nativamente com chave correta em volume vazio e copia blobs a outro Moto inacessível à origem. Verifica MIME/anexo, ausência de mensagem posterior e entrega nova.

Resultado ainda pendente. Se aprovado, demonstra backup nativo online **local** (FileSystem) e restauração com blobs externos simulados, não backup nativo direto S3/B2, não confirma operação agendada ou RPO/RTO de cliente; não substitui prova de consistência entre snapshot metadata e blobs/versions sob escrita concorrente. O arquivo de configuração, chaves e dados do webmail continuam sendo tratados separadamente. A prova do backup frio remoto B2 real sintético está registrada em [BACKUP-REMOTO-RESTORE.md](https://github.com/alexdeovidal/hostei-mail/blob/hostei-runtime-hardening/BACKUP-REMOTO-RESTORE.md).

Comandos de referência para a versão exata (exclusivamente depois do ambiente de laboratório autenticado):

    stalwart-cli update DataRetention --field 'backupTarget={"@type":"FileSystem","path":"/backup"}' --field backupCompression=zstd --field backupVerify=full --field backupEncryptionKey=ID_CHAVE_BACKUP
    stalwart-cli create Task/StoreMaintenance --field maintenanceType=backup --field 'status={"@type":"Pending","due":"DATA_UTC_APROVADA"}'

Monitorar evento store.data-store-backed-up, manifest.json final e origem em execução; preservar o resultado no inventário privado. Restaurar em outra instalação offline apenas com volumes novos e configuração para a base limpa:

    stalwart --config /etc/stalwart/config.json --restore-backup /backup --backup-name NOME_EXATO --backup-key-file /run/secrets/backup.key

Não usar --force, não executar em produção sem autorização, não incluir material/chave no comando. Chave blob e chave backup são distintas e devem ser recuperadas exatamente; envolver em cápsulas criptográficas para custódia separada antes de operar produção. Não alterar DNS, cliente ou B2 real neste ensaio.
