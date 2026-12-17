---
name: logos-crypto-grants
description: Skill do módulo logos-crypto — fluxo de delegação de credenciais: grants efêmeros com binding ao contexto (AAD), escopo por pedido, vault KEK/DEK à prova de dump de banco, e validação de webhooks de meio de pagamento. Usar sempre que a tarefa envolver PSP, credenciais, pedidos, webhooks ou autorização de workers. Carregada no projeto via `logos collect:skills`.
---

# logos-crypto-grants

Fluxo de delegação de credenciais do ecossistema logos: um admin autoriza workers a usar credenciais (ex.: token de PSP) e cada pedido comunica-se com o meio de pagamento de forma individual e efêmera. Esta skill trava o modelo para que nenhuma implementação deriva dele.

## Princípios

1. Bearer token é proibido: capability sempre vinculada ao contexto. O AAD do envelope AES-256-GCM é o fingerprint canônico do contexto autorizado (worker_id, tenant_id, environment, namespace CDI e, no escopo por pedido, order_id). AAD divergente → GCM rejeita. Um grant roubado fora do destino é ruído.
2. O valor nunca se multiplica: o token da conta (ex.: sk_live) vive em um único lugar, o crypto.vault (KEK/DEK). O que se multiplica é material derivado e escopado: order_key = HKDF(dek, info='order:' + order_id + ':' + jti). Derivação é one-way; N vazamentos não somam acesso. Trocar "1 artefato de valor máximo/vida longa" por "N artefatos de valor mínimo/vida curta" é a decisão certa.
3. O banco é hostil por hipótese: criptografia na aplicação, antes do INSERT (nunca TDE/pgcrypto). Por linha, só {envelope, wrapped_dek, kid, key_ver}; AAD de linha obrigatório (anti-swapping); campos buscáveis via blind index (HMAC de chave derivada própria, nunca criptografia determinística). KEK é runtime-only, nunca no banco.
4. Emissão com autoridade atestada: o fingerprint vale o que a fonte atesta — identidade do worker verificada pelo logos-security (mTLS ou assinatura de workload com wallet ML-DSA), nunca o que o worker declara de si. Emissão just-in-time, exp no horizonte do checkout; revogação stateless = não renovar.

## Fluxo canônico de pedido + webhook

```
Pedido chega ao pagamento
  -> admin autoriza -> grant emitido
     (AAD = order_id + contexto; scope = payments.charge:<order_id>; exp curta)
  -> worker valida grant -> order_key = HKDF(dek, info=order) -> credencial em memória
  -> PSP: charge com Idempotency-Key = jti (retry não gera cobrança dupla)
PSP -> POST /webhooks/pmt/?wid=...
  1. verify: assinatura do PSP no header (TransactionSigner) + timestamp/nonce
  2. wid (token opaco) -> resolve tenant/integração/credential_id
  3. grant + AAD -> credencial em memória -> consulta autoritativa do valor no PSP
  4. bate com o body -> confirma; credencial descartada; nada sensível persistido
Pedido fechado -> grant expira (não renovado) -> material morto
```

## Proibições

- Chave/grant na URL: URL é o artefato mais logado da web (proxies, access logs, dashboard do PSP, referrer). URL carrega só o wid opaco ("o quê"); o canal autenticado entrega o "como". Swapping de envelope entre linhas/tenants deve falhar (AAD).
- Confiar no body do webhook para valores: o valor autoritativo é o da consulta ao PSP.
- Persistir DEK, KEK, order_key ou credencial em banco, log, cache ou query string. Uso em memória e descarte.
- Escopo amplo quando existe escopo por pedido: grant de um pedido não abre outro pedido, nem do mesmo worker.
- PAN/CVV no vault: cartões são tokenizados no PSP; a resposta a "guardar cartão" é token + metadados (brand, last4, exp), nunca criptografia própria (PCI-DSS).
- Client-side direto com o segredo do SaaS: browser/app recebe ephemeral key emitida pelo próprio PSP, atrelada ao customer.

## Auditoria e limites

- Cada uso loga jti, credential_id, worker_id, order_id, exp — nunca o envelope.
- jti ↔ pedido ↔ uso é a trilha de auditoria e a idempotency key.
- Risco residual aceito e documentado: KEK é o ponto único de falha (runtime-only, sem log, rotação via kid); runtime comprometido expõe só o escopo do grant ativo; banco comprometido não expõe nada.
- Revogação imediata (denylist de jti) é extensão store-backed do logos-security — não implementar stateful no logos-crypto.

