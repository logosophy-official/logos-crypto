from __future__ import annotations

import hashlib
import hmac
from typing import Any, Mapping

from logos_crypto.abstract import AbstractTransactionSigner
from logos_crypto.errors import CryptoError
from logos_crypto.util import b64d, b64e, canonical_json


class TransactionSigner(AbstractTransactionSigner):
    """Assinatura HMAC-SHA256 sobre a serialização canônica (JSON ordenado) do payload.

    A serialização canônica cobre a idempotency key quando presente no payload,
    então o mesmo pedido (mesma key) produz a mesma assinatura e um payload
    alterado é sempre rejeitado. Verificação usa hmac.compare_digest (tempo
    constante).
    """

    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise CryptoError('chave de transação deve ter >= 32 bytes')
        self._key = key

    async def sign(self, payload: Mapping[str, Any]) -> str:
        try:
            blob = canonical_json(payload)
        except Exception as exc:
            raise CryptoError(f'payload não serializável em JSON canônico: {exc}') from exc
        return b64e(hmac.new(self._key, blob, hashlib.sha256).digest())

    async def verify(self, payload: Mapping[str, Any], signature: str) -> bool:
        try:
            expected = hmac.new(self._key, canonical_json(payload), hashlib.sha256).digest()
        except Exception:
            return False
        try:
            given = b64d(signature)
        except Exception:
            return False
        return hmac.compare_digest(expected, given)
