from __future__ import annotations

import json
import secrets
import time
import uuid
from typing import Any, Mapping, Optional, Sequence

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from logos_crypto.abstract import AbstractEphemeralTokenService
from logos_crypto.errors import CryptoError
from logos_crypto.util import b64d, b64e, canonical_json


class EphemeralTokenService(AbstractEphemeralTokenService):
    """Token efêmero stateless: envelope AES-256-GCM (nonce + AAD) em base64url,
    com `exp` e `jti` dentro do envelope cifrado — conteúdo ilegível e íntegro.

    Contrato: stateless puro, sem store. A segurança vem do TTL curto, não de
    one-time-use; revogação por denylist de jti é extensão store-backed do
    futuro logos-security.

    Rotação: `previous_keys` mantém chaves anteriores no keyring durante o
    período de graça — tokens emitidos antes da rotação continuam validando
    (até seus `exp`); `issue` cifra só com a chave corrente.
    """

    def __init__(self, key: bytes, default_ttl: int = 300,
                 previous_keys: Sequence[bytes] = ()) -> None:
        if len(key) != 32 or any(len(k) != 32 for k in previous_keys):
            raise CryptoError('chaves efêmeras devem ter 32 bytes (AES-256)')
        if not isinstance(default_ttl, int) or default_ttl < 1:
            raise CryptoError('default_ttl deve ser int >= 1')
        self._aess = [AESGCM(key), *(AESGCM(k) for k in previous_keys)]
        self._default_ttl = default_ttl

    async def issue(self, payload: Mapping[str, Any], ttl: Optional[int] = None, aad: bytes = b'') -> str:
        ttl = self._default_ttl if ttl is None else ttl
        envelope = {'data': dict(payload), 'exp': int(time.time()) + ttl, 'jti': uuid.uuid4().hex}
        nonce = secrets.token_bytes(12)
        ciphertext = self._aess[0].encrypt(nonce, canonical_json(envelope), aad if aad else None)
        return b64e(nonce + ciphertext)

    async def validate(self, token: str, aad: bytes = b'') -> Mapping[str, Any]:
        raw = b64d(token)
        if len(raw) < 13:
            raise CryptoError('token efêmero malformado')
        envelope: Any = None
        for i, aes in enumerate(self._aess):
            try:
                envelope = json.loads(aes.decrypt(raw[:12], raw[12:], aad if aad else None))
                break
            except Exception as exc:
                if i == len(self._aess) - 1:
                    raise CryptoError('token efêmero inválido ou adulterado') from exc
        if not isinstance(envelope, dict) or 'data' not in envelope:
            raise CryptoError('token efêmero malformado: envelope sem payload "data"')
        exp = envelope.get('exp')
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            raise CryptoError('token efêmero sem exp numérico válido')
        if exp <= time.time():
            raise CryptoError('token efêmero expirado')
        return envelope['data']
