# Gate de migração: caixas, perfis e recuperação

**Estado: especificação de teste, ainda não executada.** Somente dados fictícios no Git. A migração de cada empresa deve ser autorizada e acompanhada com inventário privado por caixa, sem exportar dados pessoais para o repositório.

## Dois fluxos independentes e reconciliados

1. Mail/IMAP: inventariar contas, pastas, flags, datas e tamanhos. O conector oficial Dovecot/Postfix do Vandelay não importa mensagens marcadas como excluídas; preserve-as no backup de origem e registre a diferença explicitamente (não expurgar nem restaurar a marcação sem decisão). Copia Sieve quando configurado; encaminhamentos, compartilhamentos e determinados mapas Postfix exigem verificação/recriação. Conferir lista de perdas do preflight e relatório da execução.
2. Perfil Roundcube: exportar por catálogo de endereços, categorias e grupos, verificar importação no Bulwark. Identidades, assinaturas, From padrão, Reply-To, Bcc e respostas-modelo demandam migração própria. Autorizar aliases no motor antes de configurar as identidades; não habilitar remetente não autorizado. Calendários ou contatos de plugins externos exigem tratamento separado.
3. Conferir protocolos usados. Se POP3 estiver em uso, testar num cliente de teste com cópias mantidas localmente, comparar UIDL antes/depois e evitar downloads duplicados ou perda de cópias locais; não pressupor preservação de UIDL. Se não estiver em uso, registrar como não aplicável.

## Fixture integral de perfil (ambiente sintético)

- Domínio reservado: `example.org`; usuário `alice@example.org`, alias autorizado `suporte@example.org`, Reply-To `retorno@example.org`; nenhum e-mail externo.
- Catálogo pessoal com três contatos fictícios: Ana (`ana@example.org`), Bruno (`bruno@example.org`), Cliente sem e-mail (apenas telefone fictício). Grupos/categorias: Parceiros (Ana e Bruno) e Prioridade (Ana e Cliente sem e-mail).
- Duas identidades. A primeira é a padrão; a segunda utiliza o alias. Nome e assinatura HTML diferentes; incluir uma imagem inline sintética e link em domínio reservado. Confirmar que a assinatura correta aparece em nova mensagem, resposta e troca de identidade, com Reply-To efetivo. Validar HTML e imagem sem buscar URL externa.
- Uma pasta Arquivo, mensagens fictícias em Caixa de Entrada, Enviadas e Arquivo, flag lida, não lida, respondida e marcada como excluída; uma mensagem com anexo de pelo menos 8 MiB. Sieve fictício move assunto `HOSTEI-PARCEIRO` para Arquivo. Verificar que está ativo e executa uma vez, sem resposta/encaminhamento indevidos.
- Exportar do Roundcube e importar no Bulwark pelo método suportado. Conferir contatos, acentos, dados, categorias, associações e busca/autocomplete. Grupos podem virar categorias; validar a equivalência do uso e registrar se precisa recriar grupos de envio. Não confundir número de grupos com categorias.
- Reexecutar a importação. A detecção nativa de duplicidade usa o e-mail: o contato sem e-mail pode duplicar, por isso definir regra determinística de reconciliação por identificação de origem preservada ou comparação normalizada de campos; revisar ambiguidades manualmente, sem mesclar pessoas distintas. A aprovação exige segunda importação sem duplicatas inclusive no caso sem e-mail, com resultado documentado e sem sobrescrever dados novos indevidamente.
- Encerrar sessão, abrir novo navegador/perfil limpo e conferir que dados e configurações foram persistidos no servidor, não apenas no cache do navegador. Importar em uma caixa não deve afetar outra.
- Guardar evidência: conjunto de contagens, quantidade de perdas justificadas, hash do anexo sintético, resultado de composição/resposta e de repetição. Nunca capturas de caixas de clientes no Git público.

## Corte e rollback sem perda de mensagens

- Antes do corte, registrar checkpoint de origem/destino e sincronizar incrementalmente. Ensaio com mensagens chegando ao servidor antigo **e** novo durante transição DNS.
- Em rollback, bloquear/escoar escrita de modo coordenado onde necessário; reconciliar mensagens, pastas/flags e itens enviados/rascunhos criados do lado novo de volta ao antigo, sem apagar registros divergentes. Mapear Message-ID e outros identificadores/atributos, verificar duplicidades e executar nova sincronização com segurança. Conferir filas nos dois lados e validar recebimento, antes de concluir troca de MX/rota. MX por si só não migra mensagens que já foram entregues.
- Manter origem, backups e relatório de divergências durante a janela de reversão.

## Recuperação de armazenamento dividido

A cópia nativa de RocksDB/SQLite não inclui o bucket S3 externo. Confirmar suporte na versão e imagem fixadas, não somente na documentação atual.

1. Fazer backup consistente do banco de **metadados primeiro**, depois cópia dos objetos de blob. Registrar a hora UTC de conclusão do banco e identificador das duas cópias. Não copiar arquivos RocksDB ativos com rsync/cp. Evitar expurgo de blobs no intervalo; se usar versionamento, testar seleção de versões dos objetos no ponto correspondente ao banco e manter retenção suficiente. Versionamento sozinho não substitui cópia independente.
2. Proteger backup de metadados, configuração, segredos e chaves de criptografia adequadamente; chave de recuperação sob custódia separada e nunca no Git. Guardar blobs e backups em credenciais e locais independentes. Proibir política de expiração que remova objetos ativos.
3. Fixture: mensagem e anexo grande anteriores ao backup, nova mensagem entre snapshots e outra marcada excluída/expurgada. Definir exatamente o que deve existir no ponto restaurado.
4. Restaurar em instalação limpa de homologação, **sem acesso ao bucket primário** (usar cópia/bucket dedicado), com build Community correspondente, mesma chave recuperada por meio seguro e objetos coerentes. Confirmar leitura/download por SHA-256, contagem por pasta, identidades/contatos, Sieve, mensagens novas, filas e possibilidade de reconstrução do índice. Verificar ausência de referências sem blob; diferenças de objetos mais novos devem ser registradas, não apagadas automaticamente.
5. Medir duração para disponibilidade de e-mail e busca, RPO/RTO, disco temporário durante restore/reindexação, consumo e custos.

| Evidência de recuperação | Resultado |
|---|---|
| Versão e digest das imagens | Pendente |
| Identificador e UTC do snapshot de metadados | Pendente |
| Identificador e ponto de objetos/versionamento | Pendente |
| Referência protegida de recuperação de chaves (nunca a chave) | Pendente |
| Mensagens esperadas, recuperadas, faltantes e órfãos | Pendente |
| SHA-256 do anexo de teste e leitura no webmail | Pendente |
| Tempo para e-mail funcional e reindexação | Pendente |
| Teste de nova entrega/filas e rollback | Pendente |

**Critério de liberação:** nenhum item pendente ou perda não explicada, reconciliação aprovada, restauração verificada e aceite do piloto antes do corte real.

Fontes oficiais:
- [Stalwart: migração Dovecot/Postfix](https://stalw.art/docs/migration/sources/dovecot/)
- [Bulwark: migração Roundcube](https://docs.bulwarkmail.org/guides/migration/roundcube)
- [Stalwart: ordem dos backups e recuperação](https://stalw.art/docs/management/backup/)
- [Stalwart: criptografia de blobs](https://stalw.art/docs/encryption/blob-store/)
- [Dovecot: POP3](https://doc.dovecot.org/main/core/config/pop3.html)
