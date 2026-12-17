# logos-crypto

Módulo de serviços criptográficos do ecossistema logos: tokens (opaco, assinado ML-DSA pós-quântico, cifrado AES-256-GCM), tokens efêmeros stateless, assinatura de transações (HMAC-SHA256), CSRF (signed double-submit), hash de senhas (scrypt/PBKDF2), vault (envelope encryption KEK/DEK à prova de dump) e grants efêmeros escopados — tudo como recursos CDI. Fundação do futuro `logos-security`.

Gerado a partir de [logos-module-template](https://github.com/logosophy/logos-module-template).

## Estrutura

```
logos-crypto/
├── pyproject.toml                  # deps logos-cdi (index privado Gemfury) + cryptography>=45
├── src/logos_crypto/
│   ├── __init__.py                 # CryptoModule: registra os recursos crypto.* (secret encapsulado, HKDF)
│   ├── abstract.py               # contratos ABC dos serviços
│   ├── tokens.py                   # TokenFactory + tipos opaque/signed/encrypted
│   ├── ephemeral.py                # EphemeralTokenService (AES-256-GCM stateless, TTL no envelope)
│   ├── transaction.py              # TransactionSigner (HMAC-SHA256, serialização canônica)
│   ├── csrf.py                     # CsrfService (signed double-submit, janela temporal)
│   ├── password.py                 # ScryptHasher / Pbkdf2Hasher (needs_rehash)
│   ├── vault.py                    # VaultService (DEK por credencial, KEK runtime-only, blind index)
│   ├── grants.py                   # GrantService (grants efêmeros com binding ao contexto via AAD)
│   └── skills/                     # skills do módulo (logos-crypto, logos-crypto-grants)
├── tests/
│   └── test_crypto.py              # suíte completa (container + cada serviço)
└── .github/workflows/ci.yml        # test (push/PR) + publish no Gemfury (tags v*)
```

## Usando

```python
import secrets
from logos_cdi.application import Application
from logos_crypto import CryptoModule

app = Application(modules=[CryptoModule(secret_key=secrets.token_bytes(32))])

token_factory = app.get('crypto.token_factory')
token = await token_factory.issue('encrypted', {'sub': 'user-1'})

signer_cls = app.get('crypto.transaction')
signer = signer_cls(**app.get('crypto.transaction.options'))
signature = await signer.sign({'amount': 1990, 'idempotency_key': 'order_1'})
```

O `secret_key` nunca vira recurso do contexto: cada serviço recebe só a sua sub-chave derivada por HKDF (`crypto.ephemeral`, `crypto.csrf`, `crypto.transaction`, `crypto.vault`, ...).

## Desenvolvendo

```bash
uv lock && uv sync --dev     # instala deps (logos-cdi vem do index privado do Fury)
uv run pytest -q             # testes
```

> O index `https://pypi.fury.io/logosophy/` é privado: configure
> `UV_INDEX_FURY_USERNAME=<token>` (senha vazia) ou um `~/.netrc` com
> `machine pypi.fury.io`.

## Skills

- Skills **deste módulo** ficam em `src/logos_crypto/skills/<slug>/SKILL.md`
  (commitidas, empacotadas no wheel).
- Para usar no projeto: `logos collect:skills` copia as skills dos módulos da
  aplicação para `.agents/skills/<slug>/` (padrão agentskills.io, descoberto
  automaticamente, sem config e sem commit).

## Publicando

O CI publica no Gemfury ao pushar uma tag `v*`
(`git tag v0.1.0 && git push origin v0.1.0`), usando o secret `FURY_TOKEN`.
O job `test` usa o secret `FURY_READ_TOKEN` para ler o index privado.
A primeira publicação exige tornar o pacote público no Gemfury.
