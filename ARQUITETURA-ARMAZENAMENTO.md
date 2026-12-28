# Arquitetura de armazenamento do Hostei Mail (proposta para homologação)

## Componentes

- **Webmail:** Hostei Mail (fork Bulwark), protocolo JMAP, interface padrão `pt`. Aplicação independente do armazenamento de mensagens. IMAP/SMTP mantêm compatibilidade com clientes convencionais.
- **Motor:** Stalwart Community em release estável fixada. Não ativar nem reproduzir funcionalidades sujeitas a licença Enterprise.
- **Blob store:** Backblaze B2 via API S3 nativa do Stalwart. Armazenar objetos de mensagens MIME completas, anexos e outros blobs; não usar montagem de S3 como disco nem banco de dados.
- **Data store:** SSD persistente, com RocksDB ou PostgreSQL dedicado. Contém metadados de mensagens, pastas, contas, permissões, filas e configuração. Em uma evolução com computação descartável, manter PostgreSQL replicado em infraestrutura separada.
- **Busca/cache:** índice de texto em SSD persistente ou serviço de busca separado; cache em RAM e/ou Redis adequado. Medir volume de metadados, índice, memória, WAL e espaço temporário antes de escolher o tamanho da VPS. Não prometer máquina totalmente sem dados.
- **DNS/reputação:** IP exclusivo para SMTP, portas suportadas, PTR/HELO, SPF/DKIM/DMARC, TLS, limites de envio e prevenção de abuso. Web e administração por HTTPS; portas de e-mail usam TLS próprio, não o proxy HTTP.

## Modelo operacional de isolamento (decisão do projeto)

- **Clientes externos:** uma VPS/instalação dedicada por empresa, com IP de saída próprio, banco de metadados, índice, fila, bucket B2 privado, credencial, chaves de criptografia e backup independentes. Domínios adicionais da mesma empresa podem ficar nessa instalação. Um incidente ou atualização de um cliente não deve afetar os demais.
- **Operação interna:** uma instalação compartilhada exclusivamente para os domínios administrados pela própria operação, com contas, permissões e quotas separadas por domínio, limites de recurso e envio. Validar isolamento lógico no Community e não depender de recursos Enterprise sem licença.
- **Plano de gestão centralizado:** o Coolify gerencia servidores e versões, mas não concentra mensagens ou bancos dos clientes. Cada instalação usa configuração própria injetada por segredo; o painel central recebe somente métricas operacionais necessárias (disponibilidade, latência, filas, consumo, versões, backups), sem acesso indiscriminado ao conteúdo.
- **Identidade e experiência:** um mesmo produto e release versionada para todos, com configuração de domínio e marca, URLs de webmail e certificados por instalação. A instalação dedicada não exige fork separado do código.
- **Rede e continuidade:** cada servidor de e-mail dedicado tem sua própria reputação SMTP; não usar um relay comum que compartilhe riscos entre clientes sem decisão explícita. Separar ambientes de homologação e produção, implantar atualizações gradualmente, permitir rollback compatível e recuperação independente.
- **Provisionamento:** manter um modelo reutilizável de infraestrutura/Compose, inventário privado de instâncias, configuração parametrizada, testes de DNS e portas, backups e restauração por instalação. Nunca publicar credenciais, identificadores de clientes ou dados reais no repositório.
- **Aceite:** testar que duas instalações de homologação não compartilham blobs, credenciais, filas nem dados; simular indisponibilidade de uma sem interromper a outra. Na instalação interna, testar a separação de contas por domínio. Validar recuperação independente a partir de backup antes da migração real.

## Requisitos do B2

- Um bucket privado por instalação/cliente dedicado, com credencial restrita ao bucket, nunca credencial mestra. TLS válido; configurar endpoint regional e região corretos no `BlobStore` do tipo S3. O nome de usuário e a chave são fornecidos por variáveis seguras, sem aparecer em código, logs ou Git.
- Criptografia simétrica dos blobs no Stalwart antes de transmitir ao B2, com chave sob custódia própria, cópia protegida separada dos backups e procedimento de rotação/restauração. As chaves e os metadados não ficam disponíveis no bucket de blobs.
- Habilitar verificação de gravação durante a validação. Não confirmar recebimento SMTP antes de armazenamento durável; validar resposta temporária e nova tentativa quando o S3 falhar.
- O bucket de dados ativo precisa permitir operações normais de exclusão controladas pelo servidor. Não aplicar retenção imutável indiscriminada ao bucket ativo nem políticas de expiração que removam objetos ainda referenciados. Usar bucket de backup separado e versionado, com política de retenção e Object Lock apropriados.
- Comparar região do servidor e do B2, latência, throughput, limites, operações, egress e recuperação. Uma indisponibilidade do blob store primário pode impedir leitura de mensagens e gravação; planejar recuperação e redundância antes de oferecer SLA.

## Versões e compilação

A release de referência do fork Stalwart é 1.3.2 (confirmar a última estável e correções antes de implantar); o Bulwark de referência é 1.26.1. O `Cargo.toml` do fork expõe o recurso `s3`. Para compilação própria AGPL, a proposta de teste inicial é `cargo build --release -p stalwart --no-default-features --features "rocks s3"`, ou selecionar `postgres` no lugar de `rocks` quando escolher o banco externo. Validar a compatibilidade do build, WebUI, ferramentas de migração e protocolos antes de criar dados definitivos. O formato do banco AGPL-only e do build oficial com recursos Enterprise compilados difere; não alternar entre eles em produção.

## Homologação e critérios de aceite propostos

1. Criar ambiente isolado com domínio e contas de teste; registrar versões/imagens/digests e rodar lint, typecheck, unitários, integração e build. Nenhum cliente real ou segredo em testes.
2. Verificar escrita, leitura, envio, recebimento, download de anexos e pesquisa em português; executar teste de reinício, falha do S3, recuperação da fila, credencial expirada e restauração de backup. Verificar que não há êxito falso de gravação.
3. Medir crescimento do disco local durante importação e uso, latência p50/p95 da lista de mensagens, leitura/abertura de anexo, busca, e tempo de recuperação. Definir SLOs com medidas reais antes de anunciar desempenho.
4. Validar isolamento de clientes, 2FA, proteção contra phishing, permissões, limites de envio e abuso, sem transferência de dados para terceiros não aprovada.
5. Backup consistente de metadados, blobs e chaves; teste periódico de restauração em ambiente separado com contagem, integridade e simulação de perda da VPS.
6. Migrar somente o domínio autorizado após pré-validação; confirmar destino, consentimento e requisitos de proteção de dados para armazenamento externo. Manter servidor de origem disponível, sincronizar incrementalmente e validar antes de qualquer corte de DNS.

## Evolução

Começar com uma implantação dedicada e operacionalmente simples. Padronizar desde o início o modelo dedicado para clientes externos e compartilhado para domínios próprios; depois, adicionar gerenciamento de quotas e métricas, automação de provisionamento, alertas de entrega, backups e suporte, e somente então replicação do banco, múltiplas regiões, failover e redundância de armazenamento. A interface pode evoluir independentemente do motor, mantendo o protocolo JMAP e as licenças originais.

## Referências oficiais

- [Stalwart: S3-compatible](https://stalw.art/docs/storage/backends/s3/)
- [Stalwart: storage](https://stalw.art/docs/storage/)
- [Stalwart: blob encryption](https://stalw.art/docs/encryption/blob-store/)
- [Stalwart: compilation](https://stalw.art/docs/development/compile/)
- [Stalwart: backup and restore](https://stalw.art/docs/management/backup/)
- [Backblaze: B2 S3 API](https://www.backblaze.com/docs/cloud-storage-s3-compatible-api)
- [Backblaze: preços](https://www.backblaze.com/cloud-storage/pricing)

Documento de projeto, não comprova implantação nem teste em B2. Nenhuma configuração de produção é incluída.
