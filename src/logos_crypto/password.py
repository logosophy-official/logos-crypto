from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Optional

from logos_crypto.abstract import AbstractPasswordHasher
from logos_crypto.util import b64d, b64e

_MAXMEM = 256 * 1024 * 1024


class ScryptHasher(AbstractPasswordHasher):
    """scrypt (resistente a GPU/ASIC) com salt aleatório de 16 bytes por hash.

    Formato: scrypt$<n>$<r>$<p>$<salt_b64url>$<dk_b64url>. needs_rehash compara
    os parâmetros atuais com os do hash armazenado para migração de parâmetros.
    """

    scheme = 'scrypt'

    def __init__(self, n: int = 2**14, r: int = 8, p: int = 1, dklen: int = 64) -> None:
        self._n = n
        self._r = r
        self._p = p
        self._dklen = dklen

    async def hash(self, password: str) -> str:
        salt = secrets.token_bytes(16)
        dk = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=self._n, r=self._r, p=self._p,
                            dklen=self._dklen, maxmem=_MAXMEM)
        return f'scrypt${self._n}${self._r}${self._p}${b64e(salt)}${b64e(dk)}'

    async def verify(self, password: str, hashed: str) -> bool:
        try:
            scheme, n, r, p, salt_b64, dk_b64 = hashed.split('$')
            if scheme != self.scheme:
                return False
            salt = b64d(salt_b64)
            expected = b64d(dk_b64)
            dk = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=int(n), r=int(r), p=int(p),
                                dklen=len(expected), maxmem=_MAXMEM)
        except Exception:
            return False
        return hmac.compare_digest(dk, expected)

    def needs_rehash(self, hashed: str) -> bool:
        try:
            scheme, n, r, p, _, _ = hashed.split('$')
        except ValueError:
            return True
        return scheme != self.scheme or (int(n), int(r), int(p)) != (self._n, self._r, self._p)


class Pbkdf2Hasher(AbstractPasswordHasher):
    """PBKDF2-SHA256 (>= 600k iterações) como alternativa explícita ao scrypt.

    Formato: pbkdf2_sha256$<iterations>$<salt_b64url>$<dk_b64url>.
    """

    scheme = 'pbkdf2_sha256'

    def __init__(self, iterations: int = 600_000, dklen: int = 32) -> None:
        self._iterations = iterations
        self._dklen = dklen

    async def hash(self, password: str) -> str:
        salt = secrets.token_bytes(16)
        dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, self._iterations, self._dklen)
        return f'pbkdf2_sha256${self._iterations}${b64e(salt)}${b64e(dk)}'

    async def verify(self, password: str, hashed: str) -> bool:
        try:
            scheme, iterations, salt_b64, dk_b64 = hashed.split('$')
            if scheme != self.scheme:
                return False
            expected = b64d(dk_b64)
            dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), b64d(salt_b64),
                                     int(iterations), len(expected))
        except Exception:
            return False
        return hmac.compare_digest(dk, expected)

    def needs_rehash(self, hashed: str) -> bool:
        try:
            scheme, iterations, _, _ = hashed.split('$')
        except ValueError:
            return True
        return scheme != self.scheme or int(iterations) < self._iterations
