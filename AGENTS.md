# AGENTS.md — logos-crypto

Módulo de serviços criptográficos do ecossistema logos: tokens, tokens efêmeros, assinatura de transações, CSRF, hash de senhas, vault (envelope encryption) e grants efêmeros, como recursos CDI. Fundação do futuro `logos-security`.

Gerado a partir de `logosophy/logos-module-template` (cookiecutter). Leia este arquivo antes de alterar o projeto.

## Como o logos funciona

- `Application(modules=[CryptoModule(secret_key=...)])` compõe o contexto CDI; cada módulo faz `context.nested(Container({...}))` via `ContextBuilder` (estilo `logos-web-forms`: container literal e declarativo, sem loops, sem registro imperativo).
- Injeção vai pelo construtor via parâmetros do `Service(...)`; referências com `Reference`, classes por string com `Class` (`add_class`), grupos por `Group` (`add_group`, lazy quando a resolução deve ser sob demanda).
- Recursos nomeados por prefixo (`crypto.token_type:opaque`, `crypto.vault`, ...).

## Regra de ouro: o secret nunca entra no contexto

- `CryptoModule(secret_key=...)` valida na construção (>= 32 bytes) e **encapsula** o secret: não existe recurso `crypto.secret_key` e nenhum `context.get` o alcança.
- Cada serviço recebe só a sua sub-chave derivada por HKDF com info distinto (`crypto.ephemeral`, `crypto.csrf`, `crypto.transaction`, `crypto.token.encrypted`, `crypto.vault`, `crypto.vault.kek`, `crypto.grants`). Só sub-chaves vão para as options dos recursos.
- Falha explícita e cedo, sem fallback silencioso: secret fraco, signing_key não parseável, token assinado sem signing_key configurada, adulteração, expiração, AAD divergente — tudo levanta `CryptoError(ValueError)`.

## Serviços e recursos registrados

| Recurso | Implementação | Observações |
|---|---|---|
| `crypto.token_factory` | `tokens.TokenFactory` | Service; tipos no Group lazy `crypto.token_type` (opaque/signed/encrypted) |
| `crypto.token_type:signed` | `tokens.SignedTokenType` | ML-DSA-65 (FIPS 204) padrão; Ed25519 explícito; token carrega `kid`, `alg` validado, `iat`/`exp` via `ttl` |
| `crypto.ephemeral` | `ephemeral.EphemeralTokenService` | AES-256-GCM stateless, `exp`/`jti` no envelope, TTL curto |
| `crypto.transaction` + `crypto.transaction.options` | `transaction.TransactionSigner` | Class (consumidor instancia com as options); HMAC-SHA256, serialização canônica, `compare_digest` |
| `crypto.csrf` | `csrf.CsrfService` | signed double-submit, janela temporal, binding bidirecional de sessão (`session_id`) |
| `crypto.hasher_type` Group | `password.ScryptHasher` / `Pbkdf2Hasher` | scrypt padrão, pbkdf2 >= 600k; `needs_rehash` |
| `crypto.vault` | `vault.VaultService` | DEK por credencial embrulhada pela KEK (runtime-only); blind index HMAC; `open` valida `v`/`kid`/`blind_index` antes de decriptar; à prova de dump |
| `crypto.grants` | `grants.GrantService` | grant efêmero com binding ao contexto via AAD (fingerprint) e escopo por pedido |

## Convenções

- `name` no `pyproject.toml` em **kebab-case** (`logos-crypto`); pacote importável em `src/` em **snake_case** (`logos_crypto`).
- Python >= 3.14, gerenciado com `uv` (build backend `uv_build`, **wheel only**).
- Fontes `.py` em **CRLF**.
- Dependências: `logos-cdi` do index privado Gemfury `https://pypi.fury.io/logosophy/` (autenticar com `UV_INDEX_FURY_USERNAME=<token>` e senha vazia, ou `~/.netrc` com `machine pypi.fury.io`) e `cryptography>=45` (ML-DSA pós-quântico, OpenSSL 3.5+) do PyPI.
- Contratos são `ABC` com `@abstractmethod` em `abstract.py`; serviços concretos herdam dos ABCs; métodos de domínio são `async def`.
- Exceção de domínio própria: `logos_crypto.errors.CryptoError(ValueError)`.
- Imports: stdlib, linha em branco, third-party, linha em branco, local; duas linhas em branco entre definições de top level (PEP 8). Type hints em todas as assinaturas; atributos internos com `_`.

## Comandos úteis

```bash
uv lock && uv sync --dev     # instala deps (precisa do token do Fury para o logos-cdi)
uv run pytest -q             # testes (tests/test_crypto.py)
uv build --wheel              # gera só a wheel (dist/)
```

## Padrão de skills

- **Skills do módulo** ficam em `src/logos_crypto/skills/<slug>/SKILL.md` (commitidas; entram no wheel como package data): `logos-crypto` e `logos-crypto-grants`.
- **Skills coletadas no projeto** vão para `.agents/skills/<slug>/` via `logos collect:skills` e **não são commitadas** (`.agents/skills/` está no `.gitignore`). Padrão aberto agentskills.io: descoberto automaticamente, sem `skill_paths` no config.

## Publicação

CI em `.github/workflows/ci.yml`: `test` em push/PR (usa secret `FURY_READ_TOKEN`); `publish` em tags `v*` (usa secret `FURY_TOKEN`, `fury push --public` para `push.fury.io/logosophy/`). Para publicar: `git tag v0.1.0 && git push origin v0.1.0`. Na primeira publicação, tornar o pacote público no Gemfury.

## Filosofias do projeto (logos)

- **CDI como cola**: `Application(modules=[...])` compõe contextos; o módulo registra recursos declarativamente.
- **Uma responsabilidade por recurso**: cada serviço crypto é um recurso próprio, descoberto por prefixo.
- **Falha explícita e cedo**: erros de domínio são exceções próprias com mensagem clara; sem fallback silencioso em nada criptográfico.
- **Segurança por construção**: secret encapsulado (HKDF por serviço), KEK runtime-only no vault, AAD binding nos grants, comparação em tempo constante.
- **Testes em camadas**: unitário por serviço + integração montando `Application(modules=[CryptoModule(...)])`; `uv run pytest -q` verde, contagem de testes sempre crescendo a cada mudança de comportamento.
