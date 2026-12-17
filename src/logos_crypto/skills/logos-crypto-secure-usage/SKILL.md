---
name: logos-crypto-secure-usage
description: Guardrails de uso seguro do logos-crypto — regras inegociáveis para código que emite/valida tokens, CSRF, senhas, vault (envelope encryption) e grants. Carregar sempre que a tarefa escrever código que consuma CryptoModule ou qualquer serviço `crypto.*` do CDI, para não abrir brechas de segurança. Carregada no projeto via `logos collect:skills`.
---

# logos-crypto-secure-usage

Regras de uso seguro do logos-crypto. Objetivo: o programador não abrir brechas.
Cada regra tem um **nunca** e um **sempre**. Violação = bug de segurança, não estilo.

## 1. Segredo mestre (`secret_key`)

- **Nunca** hardcode, `print`, log, exception message, commit ou variável de ambiente em texto no código. Vem de secret manager ou env injetada no deploy.
- **Sempre** >= 32 bytes; deixar a validação do `CryptoModule` falhar na composição.
- **Nunca** capturar `CryptoError` de configuração para "seguir com chave default" — não existe fallback; o processo deve morrer cedo.
- **Nunca** expor `secret_key` como recurso CDI nem derivar chaves na mão: o módulo deriva sub-chaves por serviço (HKDF). Código de aplicação nunca vê a mestra.

## 2. Tokens (`crypto.token_factory`)

- Escolha o tipo pelo requisito: `opaque` (só identificador; **nunca** confiar nele como autenticação sem store/auditoria — `validate` é checagem de formato), `signed` (integridade + não-repúdio, ML-DSA-65), `encrypted` (confidencialidade, AES-256-GCM).
- **Sempre** passar `ttl` em `issue` para tokens de sessão/operação. Token sem expiração é credencial eterna.
- **Nunca** validar um token de autenticação "só pelo formato" — o tipo certo carrega expiração e assinatura/cifra que o `validate` confere.
- **Nunca** token em URL/query string (vaza em logs, referers, proxies): cookie `HttpOnly; Secure; SameSite` ou header `Authorization`.
- **Nunca** logar token completo; logar `sub`/`kid`/metadados.

## 3. CSRF (`crypto.csrf`)

- **Sempre** `generate(scope, session_id=...)` e `validate(token, scope, session_id=...)` com os MESMOS dois valores. O binding é bidirecional: token com sessão não valida sem ela, e vice-versa.
- **Nunca** chamar `validate` sem `session_id` em fluxo de usuário logado — é aí que o CSRF mora.
- `scope` granular por formulário/ação (`form:login`, `form:transfer`), nunca um scope genérico "site".
- Aceitar retorno `False` como resposta normal: o serviço nunca levanta; **nunca** mascarar `False` como `True` por conveniência.

## 4. Senhas (`crypto.hasher_type`)

- **Sempre** `ScryptHasher` (padrão) ou `Pbkdf2Hasher`; **nunca** MD5, SHA-256 puro, ou "hash caseiro" para senha.
- **Sempre** migrar via `needs_rehash`: no login, se retornar `True`, re-hash com o hasher atual e persista.
- **Nunca** comparar senha/hash com `==`; o `verify` usa tempo constante.
- **Nunca** logar senha, hash ou salt.

## 5. Vault (`crypto.vault`)

- **Sempre** cifrar na aplicação (`seal`) ANTES do INSERT; guardar o registro inteiro `{v, kid, envelope, wrapped_dek, blind_index}` sem editar campos.
- **Sempre** passar `aad` contextual (ex.: `order:123`): ele liga o envelope ao registro e bloqueia troca de linhas.
- **Sempre** buscar por `blind_index(credential_id)`, nunca por LIKE no dado cifrado.
- **Nunca** persistir KEK/DEK, nem "desembrulhar para log/debug".
- **Nunca** usar o vault para PAN/CVV: cartão é tokenizado no PSP (fora de escopo PCI-DSS).
- Exceções do `open` (`CryptoError`) são sinal de adulteração/registro trocado: tratar como incidente, não como "dado vazio".

## 6. Grants (`crypto.grants`)

- **Sempre** `context_fingerprint` não vazio e canônico (worker_id, tenant_id, ambiente, namespace); grant é capability ligada ao contexto, **não bearer token**.
- **Sempre** escopo mínimo por pedido; `attenuate` só restringe — se pedir escopo que o pai não tem, é erro de modelagem.
- TTL curto e emissão just-in-time; revogação = não renovar.

## 7. Proibições absolutas (independem do módulo)

- **Nunca** inventar cripto: sem ECB, IV/nonce fixo ou contador, `random` para segredo (usar `secrets`), base64/encoding disfarçado de cifra, concatenação manual de MAC.
- **Nunca** capturar `CryptoError` genérica e seguir em frente ("fail open"). Exceção criptográfica = falha fechada.
- **Nunca** comparar MAC/assinatura/segredo com `==` ou `in`; sempre `hmac.compare_digest` (ou delegar ao `validate` do serviço).
- **Nunca** reusar chave entre serviços/domínios: cada serviço já recebe sub-chave HKDF própria; não compartilhar a sua.
- Toda mudança de comportamento de segurança exige teste novo (`uv run pytest -q`), contagem sempre crescendo.
