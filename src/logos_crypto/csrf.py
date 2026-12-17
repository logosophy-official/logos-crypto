from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Mapping, Optional, Sequence

from logos_crypto.abstract import AbstractCsrfService
from logos_crypto.errors import CryptoError
from logos_crypto.util import b64d, b64e, canonical_json


class CsrfService(AbstractCsrfService):
    """CSRF stateless (signed double-submit): token = b64url(payload) + '.' + b64url(HMAC(payload)).

    O payload carrega escopo (scope), timestamp e nonce; session_id opcional faz
    binding bidirecional: `validate` exige que o session_id informado case com o
    `sid` do payload (token com sessão não valida sem sessão e vice-versa). A
    validação exige o MAC correto, o mesmo escopo, o timestamp numérico dentro
    da janela temporal e o binding de sessão; qualquer falha estrutural retorna
    False (nunca levanta).

    Rotação: `previous_keys` mantém sub-chaves anteriores no keyring durante o
    período de graça — tokens emitidos antes da rotação continuam validando;
    `generate` usa só a chave corrente.
    """

    def __init__(self, key: bytes, previous_keys: Sequence[bytes] = (), window_seconds: int = 900) -> None:
        if len(key) < 32 or any(len(k) < 32 for k in previous_keys):
            raise CryptoError('chaves de CSRF devem ter >= 32 bytes')
        if not isinstance(window_seconds, int) or window_seconds < 1:
            raise CryptoError('window_seconds deve ser int >= 1')
        self._keys = [key, *previous_keys]
        self._window_seconds = window_seconds

    async def generate(self, scope: str, session_id: Optional[str] = None) -> str:
        payload: dict[str, Any] = {'scope': scope, 'ts': int(time.time()), 'nonce': uuid.uuid4().hex}
        if session_id is not None:
            payload['sid'] = session_id
        blob = canonical_json(payload)
        mac = hmac.new(self._keys[0], blob, hashlib.sha256).digest()
        return b64e(blob) + '.' + b64e(mac)

    async def validate(self, token: str, scope: str, session_id: Optional[str] = None) -> bool:
        try:
            blob_b64, mac_b64 = token.split('.')
            blob = b64d(blob_b64)
            payload = json.loads(blob)
            mac = b64d(mac_b64)
            if not any(hmac.compare_digest(hmac.new(k, blob, hashlib.sha256).digest(), mac)
                       for k in self._keys):
                return False
            if payload.get('scope') != scope:
                return False
            ts = payload.get('ts')
            if not isinstance(ts, (int, float)) or isinstance(ts, bool):
                return False
            if payload.get('sid') != session_id:
                return False
            if abs(time.time() - ts) > self._window_seconds:
                return False
            return True
        except Exception:
            return False
