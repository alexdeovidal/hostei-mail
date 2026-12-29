# Validação de entrega e virada de domínio

Este procedimento é um checklist de aceitação; não é evidência de que um domínio real já esteja em produção.

## 1. Preparação sem alterar o recebimento

- Inventariar os registros autoritativos MX, TXT/SPF, DKIM e DMARC; guardar a configuração anterior no cofre operacional. Não apagar seletores utilizados pelo servidor antigo.
- Conferir o hostname SMTP público, PTR com resolução direta correspondente (A/AAAA), identidade EHLO e certificado válido. Verificar cada IP que realmente pode originar SMTP; não anunciar IPv6 de saída até estar autenticado de forma equivalente.
- Publicar exclusivamente as chaves DKIM **públicas** do domínio correto e acrescentar a origem SMTP nova ao SPF existente, sem duplicar registros SPF e sem remover emissores válidos. Verificar a resolução autoritativa e em resolvedor público antes de enviar. Usar RSA de 2048 bits quando disponível; assinar com o domínio From alinhado. Preservar a política DMARC atual durante a coexistência.
- Não alterar MX, rota local, política DMARC ou credenciais neste passo. Não publicar dados privados, chaves DKIM privadas ou credenciais no DNS ou Git.

## 2. Prova da entrega

Usar somente mensagens sintéticas, identificador único e destinatários autorizados sob controle do operador. Uma mensagem por destino, sem anexos de clientes. Registrar horário, domínio de origem, identificador técnico, resultado SMTP final e rótulo de entrega (Inbox ou Spam), sem gravar corpo de mensagens reais. Examinar **Authentication-Results inserido pelo destinatário**, não um cabeçalho criado pelo remetente: SPF, DKIM e DMARC devem passar; confirmação de TLS e IP real devem corresponder ao servidor esperado. SMTP 250, pasta Enviados ou fila vazia sozinhos não comprovam chegada à caixa de entrada. Se houver 4xx, aguardar nova tentativa da fila; em 5xx, corrigir a causa identificada antes de repetir. Não enviar novas mensagens em massa para testar reputação.

Testar retorno a partir dos destinatários autorizados. Enquanto MX e rota local apontam para a origem antiga, o recebimento externo deve continuar na origem; uma cópia incremental pode comprovar transferência, mas não prova o recebimento público no servidor novo. Um teste SMTP direto ao servidor novo é prova separada. Verificar também autenticação obrigatória na submission, rejeição de relay não autorizado, HTTPS/JMAP e IMAP via TLS, sem exposição da administração.

## 3. Corte e reversão

Só iniciar após inventário e recibos de importação conferidos, capacidade/limites, backup independente restaurável e confirmação do operador. Fazer sincronização delta e manter origem preservada. Alterar MX e a rota de entrega local apenas do domínio aprovado; os emissores que compartilham a infraestrutura antiga podem ignorar a consulta pública de MX quando a entrega local está habilitada. Confirmar ambos os caminhos. Testar novamente envio, retorno, rejeição de relay e pastas com mensagens sintéticas. Manter SPF/seletores antigos durante o período de coexistência; não encerrar a origem antes de reconciliar os últimos recebimentos e a propagação. Em falha, registrar erro, reverter a configuração específica anterior e reconciliar mensagens recebidas pelo período no destino, sem excluir mensagens de nenhum lado.

## 4. Operação continuada

Acompanhar fila e códigos de rejeição por destino, erros TLS, autenticação, reputação e denúncias de spam; não tentar burlar filtros. Tráfego legítimo e gradativo ajuda a formar reputação de novo IP. Google recomenda manter a taxa de spam abaixo de 0,1% e evitar atingir 0,3%; Postmaster Tools pode não apresentar dados para volume muito baixo. A entrega de um teste não garante entrega universal. Depois de identificar todos os origens legítimas, programar evolução controlada do DMARC para proteção contra falsificação, com relatórios e monitoramento; evitar impor uma política restritiva sem verificar outras fontes. Proteger limites por conta e detecção de abuso sem afrouxar antispam.

Referências oficiais:
- [Gmail: requisitos de remetente e entregabilidade](https://support.google.com/mail/answer/81126)
- [Gmail: códigos e erros SMTP](https://support.google.com/mail/answer/3726730)
- [Gmail: Postmaster Tools](https://support.google.com/mail/answer/14668346)
- [Stalwart: certificados TLS](https://stalw.art/docs/server/tls/certificates/)
- [Stalwart: DNS](https://stalw.art/docs/server/dns/records/)

Os resultados de cada instalação são registros operacionais privados, não devem ser colocados neste repositório público.
