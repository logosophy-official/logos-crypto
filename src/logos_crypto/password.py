from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Optional

from logos_crypto.abstract import AbstractPasswordHasher
from logos_crypto.errors import CryptoError
from logos_crypto.util import b64d, b64e

_MAXMEM = 256 * 1024 * 1024


class ScryptHasher(AbstractPasswordHasher):
    """scrypt (resistente a GPU/ASIC) com salt aleatório de 16 bytes por hash.

    Formato: scrypt$<n>$<r>$<p>$<salt_b64url>$<dk_b64url>. needs_rehash compara
    os parâmetros atuais com os do hash armazenado para migração de parâmetros.
    """

    scheme = 'scrypt'

    def __init__(self, n: int = 2**14, r: int = 8, p: int = 1, dklen: int = 64) -> None:
        if n < 2 or r < 1 or p < 1 or dklen < 32:
            raise CryptoError('parâmetros de scrypt fracos: exige n >= 2, r >= 1, p >= 1 e dklen >= 32')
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
            n_i, r_i, p_i = int(n), int(r), int(p)
            if n_i > self._n or r_i > self._r or p_i > self._p:
                return False
            if n_i < 2 or r_i < 1 or p_i < 1:
                return False
            salt = b64d(salt_b64)
            expected = b64d(dk_b64)
            if len(expected) < 32:
                return False
            dk = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=n_i, r=r_i, p=p_i,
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
        if iterations < 1 or dklen < 32:
            raise CryptoError('parâmetros de pbkdf2 fracos: exige iterations >= 1 e dklen >= 32')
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
            iterations_i = int(iterations)
            if iterations_i > self._iterations or iterations_i < 1:
                return False
            expected = b64d(dk_b64)
            if len(expected) < 32:
                return False
            dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), b64d(salt_b64),
                                     iterations_i, len(expected))
        except Exception:
            return False
        return hmac.compare_digest(dk, expected)

    def needs_rehash(self, hashed: str) -> bool:
        try:
            scheme, iterations, _, _ = hashed.split('$')
        except ValueError:
            return True
        return scheme != self.scheme or int(iterations) < self._iterations
