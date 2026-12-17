---
name: logos-crypto
description: Skill do módulo logos-crypto — serviços criptográficos do ecossistema logos: tokens (opaco/assinado ML-DSA/cifrado), tokens efêmeros, assinatura de transações, CSRF, hash de senhas, vault (envelope encryption KEK/DEK) e grants efêmeros escopados. Carregada no projeto via `logos collect:skills`.
---

# logos-crypto

Serviços criptográficos reutilizáveis do ecossistema logos, fundação do futuro logos-security. Primitivas: ML-DSA-65 (assinatura pós-quântica, FIPS 204 via cryptography>=45/OpenSSL 3.5+), AES-256-GCM, HMAC-SHA256, scrypt, HKDF.

A classe do módulo é `CryptoModule` em `src/logos_crypto/__init__.py`; serviços em `token.py`, `ephemeral.py`, `transaction.py`, `csrf.py`, `password.py`, `vault.py`, `grant.py`; ABCs em `abstract.py`.

## Composição

```python
Application(modules=[
    CryptoModule(secret_key=..., signing_key=..., previous_keys=[...]),
])
```

- `secret_key`: >= 32 bytes, validada na construção. Erro na composição, nunca fallback silencioso.
- `signing_key`: chave privada ML-DSA (padrão); Ed25519 aceito como alternativa explícita para tokens compactos.
- O secret nunca é recurso do CDI: não existe `crypto.secret_key` no contexto; nenhum `context.get` alcança a mestra. O módulo deriva sub-chaves por serviço via HKDF (info distinto) e injeta só as sub-chaves nas options dos recursos.

## Regras inegociáveis deste módulo

- Container literal e declarativo (ContextBuilder), sem loops, sem registro imperativo, regexes inline no próprio Container.
- Recursos de "tipo" cadastram apenas a classe via `Class(path)`, nunca Singleton/instância. Instanciar cabe a factory com options.
- Métodos de domínio são `async def`; callbacks aceitam sync ou async.
- `__init__.py` só com o CryptoModule; sem re-exports em massa, sem `__all__`; consumidores importam dos submódulos.
- Comparação de segredos sempre em tempo constante (`hmac.compare_digest`).
- Nonce aleatório novo por operação AES-GCM (nunca contador compartilhado).
- Nada sensível em log: logar `jti`/metadados, nunca envelope ou chave.

## Recursos registrados

- `crypto.token_type:{opaque,signed,encrypted}` + `crypto.token_factory` — tokens opacos (`sk_...`), assinados (ML-DSA, `kid` no envelope) e cifrados.
- `crypto.ephemeral_token` — envelope AES-256-GCM stateless com `exp`/`jti`; segurança por TTL curto, não por one-time-use.
- `crypto.transaction:{hmac,signed}` — HMAC-SHA256 ou ML-DSA sobre serialização canônica + `kid` + timestamp/nonce (anti-replay). Para webhooks: valida a assinatura do PSP no header; URL só carrega `wid` opaco de roteamento — nunca chave na URL.
- `crypto.csrf` — signed double-submit, janela temporal, binding a escopo.
- `crypto.password` / `crypto.hasher_type:{scrypt,pbkdf2}` — scrypt padrão; `needs_rehash` para migração.
- `crypto.vault` — envelope encryption com KEK/DEK: KEK runtime-only (nunca no banco); por linha guarda-se só `{envelope, wrapped_dek, kid, key_ver}`; AAD de linha obrigatório (anti-swapping); blind index (HMAC de chave derivada própria) para campos buscáveis. Dump do banco não abre nada.
- `crypto.grant` — grants efêmeros escopados: AAD = fingerprint canônico do contexto (worker_id, tenant_id, environment, namespace CDI, e `order_id` no escopo por pedido); scope `payments.charge:<order_id>`; derivação por pedido `order_key = HKDF(dek, info='order:'+order_id+':'+jti)`; `jti` é a idempotency key da chamada ao PSP. Grant roubado sem o contexto exato é inútil (não é bearer token). Emissão exige contexto atestado (logos-security); emissão just-in-time; revogação = não renovar.
- `crypto.wallet` / key rotation — pares ML-DSA com backup cifrado (scrypt + AES-256-GCM); `kid` por chave, grace period para chaves anteriores (validam marcando `stale`); trocar algoritmo é rotação de chave, não redesign.

## Fora de escopo (documentado, não implementar aqui)

- PAN/CVV: cartões são tokenizados no PSP; vault não é solução PCI-DSS. Utilitários não-sensíveis permitidos: Luhn, BIN→bandeira, `last4`.
- Client-side direto com PSP: usar ephemeral key do próprio PSP.
- Revogação imediata / denylist de `jti`: extensão store-backed do logos-security; no logos-crypto o stateless prevalece.
- Custódia de blockchain / HD wallets BIP32 (não há derivação hierárquica padrão para ML-DSA).

## Desenvolvimento

- Python >= 3.14, uv (wheel only), dependências `logos-cdi` e `cryptography>=45`; index Gemfury (fury).
- Testes: `uv run pytest -q`; toda mudança de comportamento exige teste novo (`tests/test_crypto.py`), contagem sempre crescendo.
- Fontes `.py` em CRLF; ABCs em `abstract.py`; tipagem via `typing`; sem imports inline dentro de método.
- Release: bump de versão → tag anotada `vX.Y.Z` → publish no Gemfury via CI (fury push --public); primeira publicação exige tornar o pacote público no Gemfury.

