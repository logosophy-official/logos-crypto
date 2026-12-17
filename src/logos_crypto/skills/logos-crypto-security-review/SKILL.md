---
name: logos-crypto-security-review
description: Checklist de revisão de segurança para código que usa logos-crypto — valida PRs e mudanças contra as brechas típicas (segredo em log/config, token em URL, CSRF sem binding de sessão, falha aberta em CryptoError, vault mal usado, senha com hash fraco). Carregar sempre que a tarefa for revisar, auditar ou aprovar código que toque tokens, sessões, senhas, credenciais, vault, CSRF, grants ou webhooks. Carregada no projeto via `logos collect:skills`.
---

# logos-crypto-security-review

Modo de uso: primeiro faça o **teste de mesa do fluxo** (Bloco 0), depois revise o diff/PR contra os blocos abaixo. Cada item é **reprovar** se violado.
Na dúvida entre "funciona" e "seguro", reprovar e apontar o item. Rodar antes de aprovar:

```bash
uv run pytest -q
```

## Bloco 0 — Teste de mesa do fluxo (obrigatório)

Antes de ler linha a linha, percorra o fluxo inteiro em cena, como o atacante o percorreria. Para cada segredo do fluxo (secret mestre, token, senha, envelope do vault, grant), responda **na ordem** — qualquer ponto sem resposta é uma brecha em potencial:

1. **Onde nasce?** — Quem gera, com qual fonte de aleatoriedade, e o valor já nasce protegido (hash/cifra/assinado)?
2. **Como viaja?** — Por onde passa do nascimento ao consumo: URL? header? cookie? log? corpo de request? proxy? Fila?
3. **Onde dorme?** — O que é persistido, onde (banco, Redis, log, backup), e em que forma (plaintext, hash, envelope)? Um dump dessa superfície revela o quê?
4. **Como morre?** — Qual o `ttl`/expiração/rotação? Existe caminho em que o segredo não morre nunca?
5. **Quem pode ver?** — Para cada ponto das etapas 2 e 3, liste quem enxerga o valor: atacante externo, MITM, operador de banco, leitor de log, outro serviço.

Regra de reprovação: se em qualquer etapa o valor sensível aparece em plaintext numa superfície que um atacante ou insider alcança (log, URL, banco sem envelope, exception), **reprovar** e apontar a etapa.

### Exemplo 1 — Login com token assinado + CSRF

| Etapa | O que acontece | O que o atacante vê |
|---|---|---|
| Senha chega | `verify(password, hash)` — compara em tempo constante; senha nunca logada | Nada no log |
| Sessão emitida | `factory.issue('signed', {...}, ttl=...)` — `exp` no corpo assinado | Token só no cookie HttpOnly/Secure |
| Form de transferência | `csrf.generate('form:transfer', session_id=...)` | Token CSRF só no formulário da sessão |
| Submissão | `csrf.validate(token, 'form:transfer', session_id=...)` — binding bidirecional | Trocar de sessão/escopo falha |
| Expiração | `validate` rejeita `exp` vencido | Token roubado morre sozinho |

Falhas típicas que o teste de mesa pega: token em URL (etapa "viaja"), `ttl=None` (etapa "morre"), `csrf.validate` sem `session_id` (etapa "quem pode ver").

### Exemplo 2 — Credencial de PSP no vault

| Etapa | O que acontece | Dump do banco revela |
|---|---|---|
| `seal(credential_id, secret, aad=order:123)` | envelope + wrapped_dek + blind_index | Ciphertexts, nenhuma chave |
| INSERT | registro íntegro, KEK só no runtime | Nada abre |
| Busca | `WHERE blind_index = vault.blind_index(credential_id)` | Índice opaco |
| `open` com `CryptoError` | adulteração/troca de registro — incidente | — |

Falhas típicas: INSERT de plaintext ("dorme"), `aad` vazio (registro intercambiável), `except CryptoError` tratado como dado ausente (falha mascarada).

## Bloco 1 — Segredo (reprovação imediata)

- [ ] `secret_key`/chave hardcoded, em log, `print`, mensagem de exceção ou `.env` commitado? **Reprovar.**
- [ ] `except CryptoError:` seguido de `pass`/`return None`/valor default em configuração de chave? **Reprovar (fail open).**
- [ ] Algum `context.get('crypto...')` tentando alcançar chave ou derivando chave na mão em vez de usar o serviço? **Reprovar.**

Grep sugerido (ajustar paths):

```bash
rg -n "secret_key|signing_key|b64e\(.*key|os.environ\[.*SECRET" --type py
rg -n "except CryptoError" -A 2 --type py
```

## Bloco 2 — Tokens

- [ ] Token em URL, query string ou redirect? **Reprovar** (cookie HttpOnly/Secure/SameSite ou header).
- [ ] Token de autenticação emitido sem `ttl`? **Reprovar** (credencial eterna).
- [ ] Validação de token opaco usada como autenticação (formato ≠ identidade)? **Reprovar** — `opaque.validate` é checagem de formato, stateless.
- [ ] Token completo em log? **Reprovar** (logar `sub`/`kid`/`jti`).
- [ ] Comparação manual de assinatura/MAC com `==`? **Reprovar** (usar `compare_digest`/`validate` do serviço).

## Bloco 3 — CSRF

- [ ] `validate(token, scope)` sem `session_id` em fluxo autenticado? **Reprovar.**
- [ ] `generate` e `validate` com scopes diferentes (ou scope genérico compartilhado entre ações)? **Reprovar.**
- [ ] Retorno `False` convertido em `True` ("o usuário já clicou uma vez")? **Reprovar.**

```bash
rg -n "csrf.validate\(" --type py
```

## Bloco 4 — Senhas

- [ ] Hash de senha fora de `ScryptHasher`/`Pbkdf2Hasher` (MD5, SHA puro, caseiro)? **Reprovar.**
- [ ] `needs_rehash` ignorado no login (sem re-hash após migração de parâmetros)? **Reprovar.**
- [ ] Senha/hash/salt em log ou exception? **Reprovar.**
- [ ] Comparação de hash com `==`? **Reprovar.**

## Bloco 5 — Vault

- [ ] Dado sensível persistido sem `seal` (INSERT de plaintext)? **Reprovar.**
- [ ] `seal`/`open` sem `aad` contextual? **Reprovar** (registro intercambiável entre linhas).
- [ ] Registro editado campo a campo (só envelope, sem `v`/`kid`/`blind_index` juntos)? **Reprovar.**
- [ ] Busca por trecho do dado cifrado em vez de `blind_index`? **Reprovar.**
- [ ] `CryptoError` do `open` tratada como "dado ausente" com fallback? **Reprovar** — é indício de adulteração/troca de registro; é incidente.
- [ ] PAN/CVV entrando no vault? **Reprovar** (tokenização no PSP; fora de escopo PCI-DSS).

## Bloco 6 — Grants

- [ ] `context_fingerprint` vazio ou genérico (`'worker'`, `'prod'`)? **Reprovar** (grant virou bearer token).
- [ ] `attenuate` recebendo escopo ausente no pai sem tratar `CryptoError`? **Reprovar.**
- [ ] Grant com TTL longo ou emitido "para depois"? **Reprovar** (just-in-time, TTL curto).

## Bloco 7 — Cripto inventada

- [ ] `random.*` (não `secrets`) para token/nonce/chave? **Reprovar.**
- [ ] IV/nonce fixo, contador compartilhado ou reuso de nonce? **Reprovar.**
- [ ] Base64/encoding apresentado como "criptografia"? **Reprovar.**
- [ ] MAC montado por concatenação manual em vez de HMAC/`canonical_json` do serviço? **Reprovar.**

```bash
rg -n "random\.|b64e\(|\.encode\(\) \+|== .*mac|md5|sha1\(" --type py
```

## Critério de aprovação

Aprovar somente com: teste de mesa do Bloco 0 percorrido e documentado no PR (mesmo que resumido numa tabela), zero reprovações, `uv run pytest -q` verde, e toda mudança de comportamento de segurança coberta por teste novo. Achou uma brecha nova não listada aqui? Documente-a no PR e adicione o item a este checklist — ele é vivo.
