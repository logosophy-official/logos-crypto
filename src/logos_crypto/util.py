from __future__ import annotations

import binascii
import json
import re
from base64 import urlsafe_b64decode, urlsafe_b64encode
from typing import Any, Mapping

_B64URL_RE = re.compile(r'^[A-Za-z0-9_-]*={0,2}$')


def b64e(data: bytes) -> str:
    """base64url sem padding."""
    return urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64d(data: str) -> bytes:
    """Decodifica base64url estrito (regex `^[A-Za-z0-9_-]*={0,2}$`); levanta binascii.Error se inválido."""
    if not _B64URL_RE.match(data):
        raise binascii.Error('base64url inválido: caracteres fora do alfabeto ou padding excessivo')
    return urlsafe_b64decode(data + '=' * (-len(data.rstrip('=')) % 4))


def canonical_json(payload: Mapping[str, Any]) -> bytes:
    """Serialização canônica determinística (chaves ordenadas, sem espaços)."""
    return json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
