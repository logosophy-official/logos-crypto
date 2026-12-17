from __future__ import annotations

import json
from base64 import urlsafe_b64decode, urlsafe_b64encode
from typing import Any, Mapping


def b64e(data: bytes) -> str:
    """base64url sem padding."""
    return urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64d(data: str) -> bytes:
    """Decodifica base64url com ou sem padding; levanta binascii.Error se inválido."""
    return urlsafe_b64decode(data + '=' * (-len(data) % 4))


def canonical_json(payload: Mapping[str, Any]) -> bytes:
    """Serialização canônica determinística (chaves ordenadas, sem espaços)."""
    return json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
