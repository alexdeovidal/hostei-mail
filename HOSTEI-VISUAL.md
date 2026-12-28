# Hostei Mail — identidade visual e familiaridade

Branch isolada `hostei-visual`, criada sobre a homologação integrada. Não altera a prévia já aprovada, produção nem servidores reais.

## Decisões de produto

- O arranjo nativo Mountain View do Bulwark é o padrão do preset Hostei: busca global e filtros no topo, botão Escrever destacado na lateral, pastas e marcadores à esquerda, lista de largura integral e ações da mensagem próximas da leitura. Não há cópia gráfica, marcas ou ativos do Gmail. Os demais layouts permanecem disponíveis em Configurações > Aparência, respeitando a escolha armazenada.
- A marca de referência é a publicada pelo próprio [Hostei](https://hostei.com.br/): [logo original, PNG 158 × 40](https://hostei.com.br/wp-content/uploads/2023/11/hostei.png). SHA-256 original: `bbab32debb2aa3ad470e2d8cc486d0cd4e7e5beaf14368c20689408fa438cd4c`. Ativos derivados recortam apenas o emblema e o acomodam sobre fundo branco; a marca original é preservada.
- O azul de marca #17B1FF é usado como referência cromática; superfícies e botões usam um azul profundo #006B9E para legibilidade, com variante clara #72D2FF no tema escuro. Ações sem risco e recursos de acessibilidade continuam os existentes. Tema e personalização administrativa continuam disponíveis.
- O botão Escrever tem cantos moderados e fundo sólido; seleção de pasta usa faixa lateral. Layout de telefone continua o fluxo responsivo original, com menu e leitura em uma coluna. Português é o fallback, sem retirar escolha da língua.
- LICENSE, NOTICE, créditos e link ao código correspondente da branch preservados (AGPL-3.0). Logo Hostei utilizado como marca da empresa; não é relicenciado pela AGPL.

## Como executar

1. Crie uma cópia descartável da branch e instale as dependências via `npm ci`.
2. Execute `bash hostei/build-visual-demo.sh`. O build Lite oficial produz `out/`, com entrada demo fictícia, sem servidor JMAP, sem credenciais reais, sem alteração de DNS.
3. Sirva o resultado via `npm run lite:serve` ou host estático apropriado. O modo demo não representa operação real do servidor de e-mail.
4. Para o servidor padrão, `Dockerfile` compila o preset por padrão, com fallback pt. Use `--build-arg NEXT_PUBLIC_HOSTEI_VISUAL=0` para desativar o preset visual. O modelo Coolify em `hostei/compose.coolify.yml` usa as configurações oficiais do próprio webmail para logotipo/favicon, dimensões e URL da fonte. Não coloque segredos no Git.

## Validação

A validação do preset inclui testes de config Lite, boot e componentes, exportação estática e navegação fictícia desktop/mobile. A homologação integrada anterior permanece documentada separadamente; o teste visual não constitui teste de produção, backup real ou migração TransHenry.
