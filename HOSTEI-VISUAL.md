# Hostei Mail — identidade visual e familiaridade

Branch isolada `hostei-visual`, criada sobre a homologação integrada. Não altera a prévia já aprovada, produção nem servidores reais.

## Decisões de produto

- O arranjo nativo Mountain View do Bulwark é o padrão do preset Hostei: busca global e filtros no topo, botão Escrever destacado na lateral, pastas e marcadores à esquerda, lista de largura integral e ações da mensagem próximas da leitura. Não há cópia gráfica, marcas ou ativos do Gmail. Os demais layouts permanecem disponíveis em Configurações > Aparência, respeitando a escolha armazenada.
- A marca de referência é a publicada pelo próprio [Hostei](https://hostei.com.br/): [logo original, PNG 158 × 40](https://hostei.com.br/wp-content/uploads/2023/11/hostei.png). SHA-256 original: `bbab32debb2aa3ad470e2d8cc486d0cd4e7e5beaf14368c20689408fa438cd4c`. Ativos para instalação PWA mantêm o formato anterior. Em 28/12/2026, a pedido do titular, as marcas de login e aplicação (claro/escuro) passaram a usar apenas o símbolo oficial, sem texto e sem fundo: `Hostei_Mark.svg`, com o PNG original incorporado byte a byte e recorte por viewport nas colunas 0–41 (coluna 42 transparente separa o lettering). Não há reprodução redesenhada da marca.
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


### Resultado em 28/12/2026

- Testes focados de layout, boot e configuração Lite: 170 aprovados na execução inicial. A suíte de boot passou 108/108 após adicionar teste do preset para armazenamento vazio e para preferência explícita anterior; 347/347 testes de tradução também aprovados.
- Compilação Lite oficial: TypeScript e exportação de 38 páginas (pt/en), verificador de 62 referências API documentadas e 35 páginas com CSP aprovados. A tentativa inicial foi interrompida sem código de saída; a segunda compilação foi concluída fora do tmpfs. Fonte da compilação: árvore `19a8dd8a596de3c8ff9c12afb6986b7151d807ba`, verificada como idêntica no Git remoto (commit `7d75b073c2ba80ea06982055da2e3ee4bec230a1`).
- Nova demonstração estática publicada em Site **privado separado** da demonstração anterior; status da implantação confirmado e tela de login ChatGPT observada no navegador sem sessão autenticada. URL de acesso entregue diretamente ao titular. Configuração confirmada: `demoMode=true`, `noThirdPartyTraffic=true`, `allowCustomJmapEndpoint=false`, `rememberMeEnabled=false`, sem destino JMAP. Nenhuma mensagem ou credencial real.
- O daemon de prévias locais já atendia a sessão de QA anterior. Para preservá-la, não foi interrompido. Não houve validação visual interativa desktop/mobile ou captura da nova interface dentro da sessão autenticada. Verificar essa navegação com o titular antes de promoção; a primeira demonstração continua intacta. Não houve deploy em produção.

### Ajuste visual: símbolo sem fundo (28/12/2026)

- Troca restrita às quatro URLs de logo (login/aplicação, claro/escuro) da configuração Lite e do modelo Coolify; dimensões existentes preservadas. Favicon, ícones de instalação PWA, tema, navegação e demais funcionalidades permanecem intactos.
- O Lite define `config.json` como configuração em runtime expressamente editável sem recompilação. O novo JSON foi comparado integralmente com a saída de `buildLiteConfig` com as mesmas opções do build original; igualdade confirmada e preset desativado também preservado. O SVG foi renderizado a 42×40 e conferido: 569 pixels completamente transparentes e 691 opacos, PNG incorporado byte-idêntico à marca original. Sem dependência externa.
- Exportação estática anterior preservada: alteram-se apenas o JSON, o novo SVG e a documentação da fonte do Site. Nenhum servidor real, DNS ou dados de cliente alterados. A inspeção autenticada da interface continua dependente do acesso do titular ao Site privado.

## Marca Hmail (branch hmail-branding)

Nome de produto: **Hmail** em PT/EN, inclusive título, manifesto PWA, configuração Lite e servidor. O logotipo de login combina o símbolo oficial Hostei transparente (o mesmo PNG original recortado pelo SVG existente) com a palavra `mail`, em contraste específico para tema claro/escuro. A barra superior mantém o símbolo e a palavra mail, com nome acessível Hmail; a navegação compacta mantém o ícone. O preset existente continua opt-in; fora dele a identidade upstream não muda. Não altera autenticação, armazenamento, configurações de servidor, layout escolhido pelo usuário ou atribuição e licença AGPL. O teste inclui o nome legado como entrada para impedir regressão. Branch separada para homologação, sem implantação.
