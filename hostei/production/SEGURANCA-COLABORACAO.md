# Segurança em camadas e migração integral de colaboração

Este documento define critérios de aceitação antes da virada de um domínio. É um plano de implementação e homologação, não declaração de que as proteções estejam instaladas. Dados de clientes, credenciais, IPs e evidências operacionais ficam fora deste repositório.

## 1. Arquitetura de rede

- Separar o hostname de transporte SMTP/IMAP (DNS-only, PTR/HELO consistente, certificado público) dos hostnames HTTPS de webmail, JMAP e DAV (protegidos por Cloudflare). MX e TXT ficam DNS-only; não laranjar o hostname utilizado para SMTP, IMAPS ou submissão. O proxy HTTP comum não suporta esses protocolos. Spectrum para TCP arbitrário requer produto/plano específico; não depender dele no projeto inicial.
- Preferir Cloudflare Tunnel para webmail e API HTTPS, com ingressos separados e explícitos, conectores específicos por tenant, origem local, TLS validado, hostname de origem correto e regra final 404. Alternativa: proxy HTTP Full (strict), Authenticated Origin Pulls com certificado dedicado e firewall de origem restrito à Cloudflare. Nunca usar Flexible ou desativar validação TLS. Cloudflare encerra TLS da camada HTTP: avaliar privacidade, contrato e tratamento dos dados antes de ativar proxy de webmail/API. O conteúdo autenticado não deve ser cacheado pela CDN; políticas no-store e cache bypass para login/JMAP/DAV/download/anexos/push, apenas assets estáticos públicos cacheáveis.
- JMAP session e URLs anunciadas devem apontar para hostname HTTPS protegido; CORS apenas origem exata do webmail, métodos/headers apropriados, credenciais limitadas. Testar preflight, autenticação, upload, download, SSE/WebSocket, reconnect, CalDAV/CardDAV e app passwords. Evitar desafios de navegador para APIs e aparelhos automatizados; limitar por identidade, IP real confiável e eventos de autenticação. Confiar em CF-Connecting-IP apenas por conexão autenticada/trusted proxy, nunca em cabeçalhos de cliente direto; confirmar IP real e que bans não atingem todos os usuários.
- Cloudflare HTTP DDoS/WAF não torna a VPS invisível quando MX/SPF/PTR revelam seu IP de transporte. Para esconder a origem web completamente, separar hosts e IPs; impedir acesso direto a 80/443 ao origin após teste de túnel. A proteção L3/L4 deve ocorrer no provedor antes da saturação do link. Usar firewall de rede do provedor (IPv4/IPv6) mais filtragem local; Docker publica portas por NAT e pode passar por fora do UFW, por isso validar backend e DOCKER-USER/filtragem equivalente, sem apagar regras Docker.
- SMTP 25 entrada internacional (não bloquear países), submissão 465/587 e IMAPS 993 com autenticação/TLS, se necessários; nenhuma porta desnecessária. SSH/administrativo restrito à rede de gestão ou VPN, com chave por VPS, autenticação de senha desabilitada após provar uma nova sessão independente e console de recuperação; sem abertura pública de painel, API administrativa, métricas ou Docker. Alterações em duas etapas: regras de permissão primeiro, verificação de novo acesso Coolify/console, rollback temporizado, depois bloqueio. Não publicar DAV ou JMAP administrativos por engano.
- Testar de fora: HTTPS protegido e sem acesso direto; regras WAF limitadas ao hostname certo sem afetar outros clientes; SMTP 25 STARTTLS, 465/587, IMAP 993, anti-relay, SPF/DKIM/DMARC e autenticação negativa controlada; recebimento, envio, reply, anexos e múltiplas sessões. Não prometer 100% contra invasões. Confirmar limite de upload do plano Cloudflare (100 MB no Free/Pro, conforme documentação) e limites da aplicação; anexos/MIME existentes grandes devem usar caminho privado de migração, não proxy público.
- Segurança contínua: MFA nas contas administrativas e cliente como opção planejada com app passwords, antibruteforce e antibot com limites por conta/IP, antispam e antivirus, proteção outbound contra contas comprometidas, quotas por conta, alertas de fila, espaço/RAM/CPU, falha de backup, mudanças de DNS e certificado; atualização assinada e revisão de dependências, snapshots/rollback. Rotacionar chaves escopadas e validar recuperação separada. Não afirmar saúde só por contêiner em execução.

## 2. Migração completa, além do Maildir

Mapear todas as origens do tenant por conta e perfil, inclusive múltiplos registros do webmail para mesma caixa. Identidade lógica = e-mail normalizado e host/perfil de origem; nunca misturar tenants. Não exportar a base integral do Roundcube. Somente linhas atribuídas a contas autorizadas, com vínculo de proprietário validado e sem credenciais de sincronização de terceiros em logs, Git ou manifesto público.

| Entidade | Origem | Destino e validação |
|---|---|---|
| Mensagens e pastas | Maildir/IMAP | JMAP; MIME/hash, flags, datas, pastas vazias, quotas, alias, filtros, contagem com multiplicidade |
| Identidades e assinaturas | Roundcube identities e preferências | JMAP Identity / configuração Bulwark, nome, endereço permitido, padrão, reply-to, BCC; texto e HTML, imagens/links, sanitização XSS sem perder conteúdo válido; preferências de inserção em novo/reply/forward |
| Contatos | Roundcube local e CardDAV fonte autoritativa | vCard e CardDAV/JMAP, todas propriedades UTF-8, telefones, e-mails, endereços, fotos, notas, grupos e nomes de agenda |
| Calendários | Roundcube plugin, CalDAV ou exportação ICS | calendário, cor, fuso, alarmes, UID, recorrências/EXDATE/exceções, dia inteiro, participantes e anexos, permissões; importação sem disparar convites ou respostas de calendário |
| Outros | preferências, lista automática, filtros Sieve, respostas prontas, pastas e subscrições | mapear compatibilidade, migrar o suportado, documentar exceções sem silenciosamente descartar |

CardDAV cache não é necessariamente origem autoritativa; não copiar senhas/tokens de conexões externas; verificar autorização e disponibilidade do serviço antes de migrar. Dados apenas no Outlook/telefone/calendário de terceiros não existem nos servidores de mail tradicionais: inventariar e usar exportação autorizada ICS/VCF/PST ou sincronização oficial. Não inferir ausência do calendário externo a partir de tabela Roundcube vazia.

Resolver colisões de perfis/identidades, manter mapeamento estável por origem, nunca fundir contatos ou substituir assinatura por mera igualdade de nome. Exportação privada cifrada, checksums de registros e anexos, processamento em lotes, recibos por objeto, idempotência e delta final; não mostrar conteúdo privado ao operador, log apenas agregados e erros redigidos. Validar backup completo de dados colaborativos e restore independente (metadados e B2); não liberar DNS enquanto contagens, fidelidade, permissões, UI e teste em aplicativo cliente não passarem. Preservar origem, capturar últimas mudanças, registrar lacunas e obter aceite explícito do cliente antes desativação/remoção.

## 3. Matriz de homologação

Fixtures sintéticas com dois usuários, calendários recorrentes e exceções, alarmes, convite fictício sem envio, múltiplas identidades com HTML e imagem, contatos com acentos e grupos, múltiplos perfis, duplicatas, delta e rollback; comprovar isolamento e ausência de leaks. Usar o mesmo runtime exato da produção, testar no navegador e cliente DAV em ambiente isolado. Medir capacidade real e erros; nenhum dado de cliente em CI.

## Referências oficiais

- [Cloudflare e-mail e proxy](https://developers.cloudflare.com/dns/troubleshooting/email-issues/)
- [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/) e [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)
- [Proteção do origin](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/) e [WAF](https://developers.cloudflare.com/waf/)
- [Cache e limites de upload](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/)
- [Contabo firewall de rede](https://help.contabo.com/en/support/solutions/articles/103000390430-firewall-what-is-it-and-how-does-it-protect-my-vps-vds-) e [DDoS](https://help.contabo.com/en/support/solutions/articles/103000269957-does-my-server-come-with-a-ddos-protection-/)
- [Docker firewall](https://docs.docker.com/engine/network/packet-filtering-firewalls/)
- [Stalwart segurança](https://stalw.art/docs/install/security/) e [colaboração](https://stalw.art/docs/collaboration/)
- [Roundcube identidades e assinaturas](https://docs.roundcube.net/doc/help/1.1/en_US/settings/identities.html), [vCard](https://docs.roundcube.net/doc/help/1.1/en_US/addressbook/importexport.html)
