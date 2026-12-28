# Hostei Mail — homologação e modelo Coolify

**Estado:** candidato em homologação, não autorizado para tráfego real até passar nos critérios abaixo. Código em `hostei-homologacao`; versão estável preservada em `hostei-stable`.

## Reprodutibilidade e código fonte

- Webmail: Bulwark 1.26.1, fork [Hostei Mail](https://github.com/alexdeovidal/hostei-mail). A build usa `NEXT_PUBLIC_DEFAULT_LOCALE=pt` (fallback de idioma) e `APP_NAME=Hostei Mail` (nome de aplicação). Verificar navegador português e preferência individual.
- Motor: [Hostei Mail Server](https://github.com/alexdeovidal/hostei-mail-server/tree/hostei-homologacao), Stalwart 1.3.2, commit `64f953dd8326d7115c891a177df47ca559603240`, `Dockerfile.hostei` com os recursos RocksDB e S3 sem Enterprise/Exchange. Não misturar o formato Community com uma base inicializada pelo binário que compila Enterprise.
- Manter licença e avisos originais, disponibilizar fonte correspondente da versão em execução; segredos e dados de clientes **nunca** no Git. Fixar SHA do código, digest verificado de cada imagem e das bases antes da implantação.
- O fluxo GitHub Actions compila as duas imagens localmente no runner, sem publicar containers nem acessar VPS, DNS, Backblaze real ou clientes. Testa tradução, saúde do frontend, envio/recebimento, S3 simulado e suíte de integração. A aprovação do CI não substitui o teste de backup/restauração e B2 real.
- As credenciais e domínios usados pelo teste upstream são fictícios, e usam HTTP/IMAP sem TLS estritamente no runner descartável. Não usar esse compose ou a política de autenticação permissiva do teste em produção.

## Próximos passos para cada servidor

1. Criar projeto e servidor próprio no Coolify; uma instalação por empresa externa e uma instalação compartilhada somente para domínios próprios. Usar `compose.coolify.yml` como candidato, com nome de projeto único e três volumes próprios. Não compartilhar volumes, chaves, buckets ou credenciais entre instalações.
2. Usar as imagens aprovadas **por digest** e preencher as variáveis obrigatórias pelo gerenciador de segredos do Coolify. Definir HTTPS separado para Stalwart (porta interna 8080) e Webmail (3000). Acessos administrativos restritos; configurar certificados válidos, proxy confiável e CORS restrito. O modelo não publica portas SMTP/IMAP por padrão: só publicar depois de validar TLS, segurança e DNS. Inicialização e recuperação do Stalwart via fluxo oficial, remover credenciais temporárias de recuperação dos ambientes persistentes após criar e proteger administrador.
3. Criar bucket privado da instalação com credencial própria de escopo mínimo. Não reutilizar a chave de outro serviço. Configurar BlobStore pelo WebUI/CLI usando `blobstore.b2.example.json` como modelo, substituir nome e região do bucket e manter TLS validado. Configurar chave simétrica exclusiva para Email e FileStorage antes da primeira mensagem real; salvar chave em local protegido separado e realizar restauração. Não mover blobs de uma instalação inicializada para outra por simples troca do backend.
4. Validar criação de contas, login, SMTP local, IMAP e JMAP, pesquisa, calendário e anexos; verificar bytes no bucket, leitura após reiniciar, comportamento com falha S3, retenção e exclusão controladas, backups de metadados/blobs/chaves. Com dados fictícios, simular restauração em nova VPS, medir RPO/RTO, disco, latência e segurança. Só após passar, testar Backblaze real com bucket de homologação isolado.
5. Na VPS definitiva, configurar IP de saída e PTR, HELO, SPF/DKIM/DMARC, TLS/STARTTLS, portas e reputação; publicar seletivamente 25/465/587/993 e 4190 quando necessário. Testar entregabilidade e políticas de abuso antes do corte de DNS. Não abrir painel do banco/backup à internet.
6. Inventariar caixas, aliases, filtros, contatos, calendários, pastas e mensagens. Sincronizar incrementalmente com autorização, conferir contagens, tamanho e amostras de integridade sem ler conteúdo desnecessário. Preservar o servidor original para rollback; DNS apenas após aceite. Logs rotacionados e alertas centralizados sem conteúdo de mensagens.

## Gates de liberação

- [ ] Imagens próprias compiladas, SBOM/vulnerabilidades revisadas e digests fixados.
- [ ] Testes reais de frontend, SMTP, JMAP/IMAP e S3 simulado.
- [ ] B2 real com conta/bucket de teste, criptografia e falhas simuladas.
- [ ] Backup e recuperação independente verificados (metadados, objetos, chaves).
- [ ] Isolamento entre dois servidores, configuração segura e dimensionamento sob carga.
- [ ] Migração de piloto validada e rollback documentado.
- [ ] Migração real autorizada e reconciliada; sem exclusão do servidor de origem antes da janela de segurança.

O modelo é intencionalmente conservador e não altera o DNS, não envia e-mails públicos, não utiliza credenciais reais, não contrata VPS e não implanta clientes automaticamente.

Referências: [Stalwart S3](https://stalw.art/docs/storage/backends/s3/), [criptografia de blobs](https://stalw.art/docs/encryption/blob-store/), [Coolify Stalwart](https://coolify.io/docs/services/stalwart), [Bulwark](https://github.com/bulwarkmail/webmail).
