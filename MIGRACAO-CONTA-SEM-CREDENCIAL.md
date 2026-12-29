# Contas legadas sem verificador reutilizável: homologação

Uma conta pode existir na origem com registro ativo, mas sem hash de senha válido.
Não presumir que o valor é uma senha, não tentar recuperá-la, não configurar
senha vazia ou aleatória, não redefinir credenciais e não copiar um wrapper sem
segredo. Classificar as consultas de autenticação da origem sem mostrar ou
exportar consultas, logins, segredos, hashes ou configurações privadas. Confirme
se há outra fonte de identidade ou verificador suportado; uma consulta SQL que
valida a senha fornecida e retorna nopassword após verificar o mesmo campo não
representa, por si só, outra credencial nem login sem senha.

## Prova no motor exato

CI [52526496023](https://github.com/alexdeovidal/hostei-mail/actions/runs/52526496023)
passou no artefato hardened Community 1.3.2, sem dados reais:

- Conta de usuário criada com credentials vazio, sem senha default ou aleatória,
  e permissão de envio desabilitada. HTTP Basic e IMAP LOGIN com senha vazia e
  senhas fictícias não autenticaram.
- Chave efêmera por conta e IP /32, estritamente escopada: autenticação TLS
  OAuth2, APPEND IMAP, leitura e confirmação wire/hash/flags/data pelo JMAP.
  Cross-account, administração, envio e destruição negados.
- Revogação comprovada; suspensão explícita via permissions Merge com
  disabledPermissions authenticate e emailSend. Login regular continua negado
  e mesmo uma nova chave de teste não autenticou enquanto suspensa.
- Reativação somente da fixture demonstrou que o conteúdo persistiu; última
  chave foi revogada e conta novamente suspensa. Nenhuma senha criada/resetada.

**Implantação não realizada.** O procedimento real requer aprovação específica
para cada conta sem verificador, manter origem autoritativa e destino isolado
durante ingestão; rejeitar autenticação normal e envio, revogar a chave tão logo
o lote termine, suspender autenticação explicitamente. O registro de mensagens
pode existir no destino sem disponibilizar login. Uma futura credencial precisa
ser definida pelo fluxo autorizado de segurança do titular/administrador, não
pela migração automática. Não alterar rotas/MX ou tornar a conta disponível
a clientes antes de resolver a autorização de acesso e concluir verificações.
