from __future__ import annotations

import hashlib
import hmac
from typing import Any, Mapping, Sequence

from logos_crypto.abstract import AbstractTransactionSigner
from logos_crypto.errors import CryptoError
from logos_crypto.util import b64d, b64e, canonical_json


class TransactionSigner(AbstractTransactionSigner):
    """Assinatura HMAC-SHA256 sobre a serialização canônica (JSON ordenado) do payload.

    A serialização canônica cobre a idempotency key quando presente no payload,
    então o mesmo pedido (mesma key) produz a mesma assinatura e um payload
    alterado é sempre rejeitado. Verificação usa hmac.compare_digest (tempo
    constante).

    Rotação: `previous_keys` mantém chaves anteriores no keyring durante o
    período de graça; `sign` usa só a chave corrente.
    """

    def __init__(self, key: bytes, previous_keys: Sequence[bytes] = ()) -> None:
        if len(key) < 32 or any(len(k) < 32 for k in previous_keys):
            raise CryptoError('chaves de transação devem ter >= 32 bytes')
        self._keys = [key, *previous_keys]

    async def sign(self, payload: Mapping[str, Any]) -> str:
        try:
            blob = canonical_json(payload)
        except Exception as exc:
            raise CryptoError(f'payload não serializável em JSON canônico: {exc}') from exc
        return b64e(hmac.new(self._keys[0], blob, hashlib.sha256).digest())

    async def verify(self, payload: Mapping[str, Any], signature: str) -> bool:
        try:
            blob = canonical_json(payload)
        except Exception:
            return False
        try:
            given = b64d(signature)
        except Exception:
            return False
        return any(hmac.compare_digest(hmac.new(k, blob, hashlib.sha256).digest(), given)
                   for k in self._keys)
