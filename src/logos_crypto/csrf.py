from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Mapping, Optional

from logos_crypto.abstract import AbstractCsrfService
from logos_crypto.errors import CryptoError
from logos_crypto.util import b64d, b64e, canonical_json


class CsrfService(AbstractCsrfService):
    """CSRF stateless (signed double-submit): token = b64url(payload) + '.' + b64url(HMAC(payload)).

    O payload carrega escopo (scope), timestamp e nonce; session_id opcional faz
    binding a um identificador de sessão fornecido pelo caller. A validação exige
    o MAC correto, o mesmo escopo e o timestamp dentro da janela temporal.
    """

    def __init__(self, key: bytes, window_seconds: int = 900) -> None:
        if len(key) < 32:
            raise CryptoError('chave de CSRF deve ter >= 32 bytes')
        self._key = key
        self._window_seconds = window_seconds

    async def generate(self, scope: str, session_id: Optional[str] = None) -> str:
        payload: dict[str, Any] = {'scope': scope, 'ts': int(time.time()), 'nonce': uuid.uuid4().hex}
        if session_id is not None:
            payload['sid'] = session_id
        blob = canonical_json(payload)
        mac = hmac.new(self._key, blob, hashlib.sha256).digest()
        return b64e(blob) + '.' + b64e(mac)

    async def validate(self, token: str, scope: str) -> bool:
        try:
            blob_b64, mac_b64 = token.split('.')
            blob = b64d(blob_b64)
            payload = json.loads(blob)
            mac = b64d(mac_b64)
        except Exception:
            return False
        expected = hmac.new(self._key, blob, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, mac):
            return False
        if payload.get('scope') != scope:
            return False
        if abs(time.time() - payload.get('ts', 0)) > self._window_seconds:
            return False
        return True
