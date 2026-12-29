# HBox AI — A caixa de entrada inteligente.

Identidade de produto **HBox AI**, slogan PT-BR: **A caixa de entrada inteligente.**; EN: **The intelligent inbox.**. HBoxAI.com é o domínio pretendido, não provisionado nesta mudança. A URL, origem, sessões, nomes internos de armazenamento, JMAP, conta de e-mail, Stalwart e backup permanecem os atuais.

## Identidade e origem

Pacote autorizado pelo proprietário HBoxAI(1).zip, 180730 bytes, SHA256 5ac2694c66b83eb2ada196b9f75cb6b1951a5e57a4002175e9defbf75234db3e. Copiamos byte a byte SVGs (texto em curvas), PNGs e Web icons em public/branding/hboxai, sem redesenho ou upload do ZIP inteiro. SVG logo 81f08000cb2a17ec34ae309bf445b9f773dd31cabc5b75dcf6ce3c6aaa45af14, dark c4b8af35d7e486ba40bbbea65de25599dca4c8f19143cd0f9f2682d7c31fc07d, mark fe4a3c53f9a0c23d6de1ad950f7920e9e3e69277b9c29f78cfe5c4b680ef9616. Cores: marinho #081734, cobalto #0D4CE6, azul-claro #058FFD, turquesa #00BFB5.

## Encaminhamento e rollback

A branch separada parte da revisão efetivamente homologada Hmail 1.26.3 + avatar 58d29e96d6b34daea24ffd6e9719ba44aba0d2ac. `NEXT_PUBLIC_HBOXAI_BRANDING=1` (default do Dockerfile candidato) ativa nome, logo transparente light/dark, favicon, ícone Apple, manifesto PWA com mark correto/maskable, Open Graph, cor, slogan e entrada de roadmap. `NEXT_PUBLIC_HOSTEI_VISUAL=1` continua comandando a navegação familiar; layouts e preferências não mudam. A flag HBox é build-time, desligá-la em nova compilação mantém preset Hmail; rollback operacional preferível é restaurar **imagem anterior exata**, config pin de writer/preflight anterior e volume/segredo de sessão inalterados, não recriar Stalwart. Por compatibilidade, valores antigos de marca no env/config não se sobrepõem ao novo branding quando ativo. Referências de código/licença AGPL continuam explícitas; logo não substitui atribuição de licença. A URL HBoxAI.com não é inserida em redirect nem autenticação; DNS/compra não alterados.

CI deverá verificar a imagem exata com regressões segurança/Sieve/caixas compartilhadas (testes upstream), migração Dovecot fictícia → Stalwart hardened exato, navegador da conta fictícia, marca light/dark, PWA, favicon, screenshot e o gate avatar/backup/restore da mesma imagem. Preview Lite usa somente dados fictícios, sem conta cliente, e é separado da produção. Não alegar que screenshots verificam SLA ou segurança completa.

## IA: caminho de produto, ainda desativado

A entrada HBox AI no cabeçalho e Conta abre somente roadmap informativo, marcado **IA desativada**. Não lê, envia, resume ou treina dados; nenhum SDK, provedor, credencial, endpoint ou chamada de IA foi adicionado. As extensões upstream continuam sob sua política atual.

Fases futuras, exigem aprovação e testes:
1. Resumos de conversas escolhidas explicitamente, em português, com citações para as mensagens e aviso de incerteza.
2. Sugestões de prioridade/organização e rascunhos de resposta, com revisão humana e nenhuma ação automática.
3. Recursos empresariais por tenant: flag server-side desligada por padrão; contrato e consentimento explícito, mínimo escopo, modelo local/infra própria preferido; para eventual fornecedor externo, política aprovada de retenção/treinamento e exclusão, auditoria, custos/limites por empresa, isolamento de tenant, proteção contra instruções maliciosas em e-mails e anexos, sem credenciais no cliente nem histórico usado para treinamento, e desligamento/revogação imediata. Nenhum envio, exclusão ou alteração de mensagem sem autorização humana.

Sem deploy, mudança de DNS, compra de domínio, acesso a dados ou contas reais. A implantação só é liberada após verificação do artefato, pin novo, janela de carga/migração e backup.
