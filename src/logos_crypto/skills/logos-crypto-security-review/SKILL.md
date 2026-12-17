---
name: logos-crypto-security-review
description: Checklist de revisão de segurança para código que usa logos-crypto — valida PRs e mudanças contra as brechas típicas (segredo em log/config, token em URL, CSRF sem binding de sessão, falha aberta em CryptoError, vault mal usado, senha com hash fraco). Carregar sempre que a tarefa for revisar, auditar ou aprovar código que toque tokens, sessões, senhas, credenciais, vault, CSRF, grants ou webhooks. Carregada no projeto via `logos collect:skills`.
---

# logos-crypto-security-review

Modo de uso: revisar o diff/PR contra os blocos abaixo. Cada item é **reprovar** se violado.
Na dúvida entre "funciona" e "seguro", reprovar e apontar o item. Rodar antes de aprovar:

```bash
uv run pytest -q
```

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

Aprovar somente com: zero reprovações, `uv run pytest -q` verde, e toda mudança de comportamento de segurança coberta por teste novo. Achou uma brecha nova não listada aqui? Documente-a no PR e adicione o item a este checklist — ele é vivo.
