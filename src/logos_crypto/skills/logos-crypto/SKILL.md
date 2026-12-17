---
name: logos-crypto
description: Skill do módulo logos-crypto — serviços criptográficos do ecossistema logos: tokens (opaco/assinado ML-DSA/cifrado), tokens efêmeros, assinatura de transações, CSRF, hash de senhas, vault (envelope encryption KEK/DEK) e grants efêmeros escopados, como recursos CDI. Carregada no projeto via `logos collect:skills`.
---

# logos-crypto

Serviços criptográficos reutilizáveis do ecossistema logos, fundação do futuro logos-security. Primitivas: ML-DSA-65 (assinatura pós-quântica, FIPS 204 via cryptography>=45/OpenSSL 3.5+), AES-256-GCM, HMAC-SHA256, scrypt, HKDF.

A classe do módulo é `CryptoModule` em `src/logos_crypto/__init__.py`; serviços em `tokens.py`, `ephemeral.py`, `transaction.py`, `csrf.py`, `password.py`, `vault.py`, `grants.py`; ABCs em `abstract.py`; utilitários (`b64e`/`b64d` estrito, `canonical_json`) em `util.py`.

Skills irmãs (mesma pasta, cobrem uso e revisão): `logos-crypto-secure-usage` (guardrails para quem escreve código com o módulo), `logos-crypto-security-review` (checklist + teste de mesa para quem revisa) e `logos-crypto-grants` (fluxo de delegação de credenciais).

## Composição

```python
Application(modules=[
    CryptoModule(secret_key=..., signing_key=..., csrf_window_seconds=900,
                 ephemeral_ttl=300, grant_ttl=300),
])
```

- `secret_key`: >= 32 bytes, validada na construção; `signing_key`: DER ML-DSA-65 (padrão) ou Ed25519 explícito, parseada na construção. Erro na composição, nunca fallback silencioso.
- Configs (`csrf_window_seconds`, `ephemeral_ttl`, `grant_ttl`) validadas como `int >= 1` na construção.
- O secret nunca é recurso do CDI: não existe `crypto.secret_key` no contexto; nenhum `context.get` alcança a mestra. O módulo deriva sub-chaves por serviço via HKDF (info distinto) e injeta só as sub-chaves nas options dos recursos.

## Regras inegociáveis deste módulo

- Container literal e declarativo (ContextBuilder), sem loops, sem registro imperativo, regexes inline no próprio Container.
- Recursos de "tipo" cadastram apenas a classe via `Class(path)`, nunca Singleton/instância. Instanciar cabe a factory com options.
- Métodos de domínio são `async def`; callbacks aceitam sync ou async.
- `__init__.py` só com o CryptoModule; sem re-exports em massa, sem `__all__`; consumidores importam dos submódulos.
- Comparação de segredos sempre em tempo constante (`hmac.compare_digest`).
- Nonce aleatório novo por operação AES-GCM (nunca contador compartilhado); AAD vincula envelope ao contexto.
- `b64d` estrito (regex base64url, erro `binascii.Error`); toda rejeição criptográfica é `CryptoError(ValueError)`, nunca exceção cru.
- Nada sensível em log: logar `jti`/`kid`/metadados, nunca envelope, chave ou token completo.

## Recursos registrados

- `crypto.token_factory` — delega aos tipos do Group lazy `crypto.token_type`:
  - `opaque`: 256 bits aleatórios (`issue_api_key` com prefixo `sk_live_`); `validate` é checagem de formato, stateless — não é autenticação.
  - `signed`: ML-DSA-65 padrão (Ed25519 explícito); corpo com `alg` (validado) e `kid`; `issue(payload, ttl)` grava `iat`/`exp` no corpo assinado e `validate` rejeita expiração.
  - `encrypted`: envelope AES-256-GCM; `issue(payload, ttl)` grava `exp` no corpo cifrado.
- `crypto.ephemeral` — `EphemeralTokenService`: envelope AES-256-GCM stateless com `exp` (numérico, obrigatório) e `jti` no envelope; AAD contextual; segurança por TTL curto, não por one-time-use.
- `crypto.transaction` (Class) + `crypto.transaction.options` — `TransactionSigner`: HMAC-SHA256 sobre serialização canônica; `verify` em tempo constante; payload não serializável → `CryptoError` (sign) / `False` (verify). Para webhooks: validar a assinatura do PSP no header; URL só carrega `wid` opaco de roteamento — nunca chave na URL.
- `crypto.csrf` — signed double-submit: `generate(scope, session_id=None)` e `validate(token, scope, session_id=None)` com binding bidirecional de sessão, timestamp numérico dentro da janela; retorna `bool`, nunca levanta.
- `crypto.hasher_type` (Group: `scrypt`, `pbkdf2`) — `ScryptHasher` padrão (construtor valida `n>=2, r>=1, p>=1, dklen>=32`), `Pbkdf2Hasher` (>= 600k iterações); `verify` rejeita parâmetros acima dos configurados e digest < 32 bytes; `needs_rehash` guia migração de hashes fracos.
- `crypto.vault` — `VaultService`: envelope encryption KEK/DEK; KEK runtime-only (nunca no banco); registro por linha `{v, kid, envelope, wrapped_dek, blind_index}` guardado íntegro; envelope cifrado com AAD `crypto.vault.envelope:v1\x00<credential_id>\x00<aad>`, `wrapped_dek` com AAD próprio; `open` valida `v`/`kid`/`blind_index` antes de decriptar (troca de linhas inteira rejeitada); busca por `blind_index` (HMAC), nunca por LIKE no dado cifrado. Dump do banco não abre nada.
- `crypto.grants` — `GrantService`: grant efêmero escopado com binding ao contexto via AAD (`context_fingerprint` não vazio); `attenuate` só restringe (caveats/Macaroon), exige `scopes: list[str]` não vazio no pai e resultado serializável; TTL curto, emissão just-in-time; revogação = não renovar.

## Fora de escopo (documentado, não implementar aqui)

- PAN/CVV: cartões são tokenizados no PSP; vault não é solução PCI-DSS.
- Client-side direto com PSP: usar ephemeral key do próprio PSP.
- Revogação imediata / denylist de `jti` ou nonce CSRF: extensão store-backed do logos-security; no logos-crypto o stateless prevalece (o `jti`/nonce ficam no payload como âncora futura da denylist).
- Rotação de chaves / múltiplas signing keys (`previous_keys`): ainda não existe; quando surgir, será rotação por `kid`, não redesign.
- Custódia de blockchain / HD wallets BIP32 (não há derivação hierárquica padrão para ML-DSA).

## Desenvolvimento

- Python >= 3.14, uv (wheel only), dependências `logos-cdi` e `cryptography>=45`; index Gemfury (fury).
- Testes: `uv run pytest -q` (`tests/test_crypto.py`); toda mudança de comportamento exige teste novo, contagem sempre crescendo.
- Fontes `.py` em CRLF; ABCs em `abstract.py`; tipagem via `typing`; sem imports inline dentro de método.
- Release: bump de versão → tag anotada `vX.Y.Z` → publish no Gemfury via CI (fury push --public); primeira publicação exige tornar o pacote público no Gemfury.
