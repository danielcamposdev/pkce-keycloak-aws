# PKCE na prática com Keycloak

Um front-end sem framework que executa o fluxo **Authorization Code + PKCE** contra um Keycloak real, mostrando cada etapa na tela: `code_verifier`, `code_challenge`, retorno do `code` e troca pelos tokens. Inclui um botão que simula o roubo do `code`, para ver o PKCE barrando o ataque.

Com o token em mãos, a página chama uma **API em Go** que valida o token e libera cada rota conforme a role do usuário.

O Terraform deste repositório cria todo o ambiente na AWS com um comando, para quem não pode ou não quer instalar o Docker no próprio PC.

> **Ambiente de estudo.** O Keycloak roda em modo de desenvolvimento, com banco embutido e sem TLS. Não use em produção.

## O que é o PKCE

Um aplicativo que roda no navegador não consegue guardar um `client_secret`: qualquer pessoa pode ler o código dele. Sem outra proteção, quem interceptasse o `code` devolvido pelo login poderia trocá-lo por tokens.

O PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)) resolve isso com um segredo criado a cada login:

```mermaid
sequenceDiagram
    participant App as Front-end
    participant KC as Keycloak
    App->>App: Gera o code_verifier (aleatório)
    App->>App: code_challenge = BASE64URL(SHA-256(verifier))
    App->>KC: /auth com o code_challenge
    KC->>KC: Usuário faz login
    KC-->>App: Redireciona com o code
    App->>KC: /token com o code e o code_verifier
    KC->>KC: Refaz o hash e compara com o challenge
    KC-->>App: Tokens, ou invalid_grant se não bater
```

Quem roubar só o `code` não tem o `code_verifier`, que nunca passou pela URL.

## Arquitetura

```mermaid
flowchart LR
    subgraph PC["Seu PC"]
        B["Navegador<br/>localhost:9099"]
        C["AWS CLI (túnel)"]
    end
    subgraph AWS["VPC própria"]
        E["EC2 Instance<br/>Connect Endpoint"]
        subgraph EC2["EC2 t3a.small"]
            N["nginx<br/>front-end"]
            K["Keycloak"]
            A["API em Go"]
        end
    end
    B --> C -->|HTTPS| E -->|SSH| N -->|/auth| K
    N -->|/api| A -->|chaves públicas| K
```

- **Por que `localhost`?** O navegador só libera a `crypto.subtle`, usada no SHA-256, em HTTPS ou `localhost`. Com o túnel, não é preciso ter domínio nem certificado.
- **Por que um túnel?** Nenhuma porta fica aberta para a internet. Ele passa por HTTPS, então funciona também em redes que bloqueiam a porta 22.

## Subir na AWS com Terraform

### Pré-requisitos

- [Terraform](https://developer.hashicorp.com/terraform/install) 1.5 ou mais novo
- [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), com credenciais que possam criar recursos de EC2 e VPC
- Cliente SSH (já incluído no Windows 10/11, macOS e Linux)

Confira a conta em que você vai criar os recursos:

```
aws sts get-caller-identity
```

### Passo a passo

**1. Baixe o projeto e crie o ambiente.** O Terraform mostra o que será criado e pede confirmação.

```
git clone https://github.com/danielcamposdev/pkce-keycloak-aws.git
cd pkce-keycloak-aws/terraform
terraform init
terraform apply
```

Se você usa um perfil da AWS CLI, acrescente `-var perfil_aws=NOME_DO_PERFIL` ao `apply` e ao `destroy`, ou copie `terraform.tfvars.example` para `terraform.tfvars`.

**2. Espere alguns minutos** até o Docker e o Keycloak terminarem de subir.

**3. Abra o túnel** com o comando mostrado em `tunel`. Responda `yes` na primeira conexão e deixe a janela aberta.

```
terraform output -raw tunel
```

**4. Veja as senhas** no terminal que o túnel abriu, já dentro da máquina:

```
sudo cat /opt/pkce/credenciais.txt
```

**5. Acesse no navegador:**

| Endereço | Usuário |
|---|---|
| `http://localhost:9099` (aplicação) | `aluno` (role `leitor`) ou `professor` (roles `leitor` e `editor`) |
| `http://localhost:9099/auth/admin/` (painel do Keycloak) | `admin` |

**6. Remova tudo ao terminar:**

```
terraform destroy
```

### Custo

Cerca de **US$ 0,03 por hora** em `us-east-1`, somando máquina, disco e IP público, sem impostos (preços sob demanda de dezembro de 2026).

Como proteção contra esquecimento, a máquina **se exclui sozinha 8 horas** após ser criada, junto com o disco e os dados do Keycloak. A rede e o endpoint continuam existindo, sem cobrança por hora; rode `terraform destroy` para removê-los também.

### Variáveis

| Variável | Padrão | Para que serve |
|---|---|---|
| `perfil_aws` | credenciais padrão | Perfil da AWS CLI |
| `regiao` | `us-east-1` | Região da AWS |
| `tipo_instancia` | `t3a.small` | Tipo x86_64 com pelo menos 2 GB de memória |
| `porta` | `9099` | Porta no seu PC e na máquina |
| `horas_ate_excluir` | `8` | Prazo da exclusão automática; `0` desativa |
| `nome` | `pkce-estudo` | Nome e tag dos recursos |

Mudar `porta`, `horas_ate_excluir` ou os arquivos da aplicação e aplicar de novo **recria a máquina**, com senhas novas.

## Rodar localmente com Docker

Se você já tem Docker, não precisa da AWS. Copie `.env.example` para `.env`, preencha as três senhas e rode:

```
docker compose up -d --build
```

Os endereços são os mesmos. Para remover, use `docker compose down`.

## A API em Go

| Rota | Quem acessa |
|---|---|
| `GET /api/publico` | Qualquer pessoa, sem token |
| `GET /api/leitor` | Quem tem a role `leitor` |
| `GET /api/editor` | Quem tem a role `editor` |

Antes de olhar a role, a API valida o token nesta ordem:

1. **Algoritmo:** aceita só `RS256`, sem confiar no que o token pede.
2. **Assinatura:** confere com as chaves públicas do Keycloak (JWKS). Qualquer alteração no token invalida a assinatura.
3. **Emissor, destino, tipo e validade:** `iss`, `aud` (precisa conter `api-estudo`), `typ` (só access token), `exp` e `nbf`.

- **401:** a API não sabe quem é você, porque o token falta ou não é válido.
- **403:** a API sabe quem é você, mas falta a role.

A validação usa só a biblioteca padrão do Go para deixar cada etapa à mostra. **Em um projeto real, use uma biblioteca mantida**, como a [go-oidc](https://github.com/coreos/go-oidc). Para rodar os testes, com Go instalado:

```
cd api
go test ./...
```

## Roteiro de estudo

1. **Fluxo normal:** clique em *Gerar* e entre com o `aluno`. Observe que a URL leva só o `code_challenge`. Depois, troque o `code` com o verifier correto.
2. **Code roubado:** recomece e use *Simular code roubado*. O Keycloak responde `invalid_grant`.
3. **Sem PKCE:** copie a URL da etapa 2, apague `code_challenge` e `code_challenge_method` e abra. O Keycloak recusa, porque o cliente exige `S256`.
4. **Roles na API:** com o `aluno`, chame `/leitor` (200) e `/editor` (403). Saia, entre com o `professor` e repita: as duas respondem 200.
5. **Token adulterado:** o botão troca as roles dentro do token sem refazer a assinatura. A API responde 401.
6. **Token errado:** envie o `id_token` para a API. A assinatura é válida, mas ele não foi feito para ela: 401.
7. **Mudança de role:** no painel, dê a role `editor` ao `aluno` e chame `/editor` de novo. Continua 403 até sair e entrar outra vez, porque as roles ficam gravadas no token.
8. **No painel:** no realm `estudo-pkce`, abra o cliente `spa-pkce` e veja o cliente público, a `redirect_uri` exata, o método do PKCE e o mapper que põe `api-estudo` no `aud`.

A página também confere o `state` (contra respostas forjadas) e o `nonce` (contra reuso do `id_token`). Ela **não** valida a assinatura dos tokens, apenas os exibe; quem valida é a API. Em um projeto real, use uma biblioteca OIDC mantida.

## Segurança do ambiente

- A máquina só aceita SSH vindo do EC2 Instance Connect Endpoint; o IP público serve apenas para a saída à internet.
- As senhas são geradas dentro da máquina. Não passam pelo Terraform, não ficam no `tfstate` nem no repositório.
- Disco criptografado, IMDSv2 obrigatório e nenhuma permissão da AWS atribuída à máquina.
- Evite usar o usuário root da AWS: prefira um usuário ou role com permissão para EC2 e VPC.

## Problemas comuns

| Sintoma | O que fazer |
|---|---|
| O navegador diz que a conexão foi recusada | O túnel não está aberto. Rode o comando `tunel` e deixe a janela aberta |
| A página parou de responder depois de um tempo | O túnel dura no máximo 1 hora. Abra de novo |
| Erro 502 em `/auth`, ou 503 na API | O Keycloak ainda está subindo. Aguarde um pouco |
| A API responde `token expirado` | O access token dura 5 minutos. Recomece o fluxo |
| `Invalid parameter: redirect_uri` | Use `localhost` e a porta configurada, não `127.0.0.1` |
| O Terraform diz `No valid credential sources found` com um perfil de `aws login` | Rode `aws sts get-caller-identity --profile NOME_DO_PERFIL` para renovar a credencial e tente de novo. Se falhar, repita o `aws login` |
| O túnel falha no Git Bash do Windows | Use o PowerShell |
| Nada sobe na máquina | Veja `/var/log/pkce-setup.log` dentro dela |
| A máquina sumiu | A exclusão automática rodou. Use `terraform apply` para criar outra |

## Estrutura

```
app/                 Front-end: index.html e app.js
api/                 API em Go: rotas, validação do token e testes
keycloak/            Realm, cliente público, roles e usuários de teste
nginx/               Serve o front-end e encaminha /auth e /api
docker-compose.yml   Os três contêineres; usado localmente e na AWS
terraform/           Rede, endpoint, máquina e script de instalação
```
