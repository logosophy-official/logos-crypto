from __future__ import annotations

import hashlib
import json
import secrets
import time
from typing import Any, Mapping, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from logos_crypto.abstract import AbstractTokenFactory
from logos_crypto.errors import CryptoError
from logos_crypto.util import b64d, b64e, canonical_json

_SIGNING_KEY_TYPES = (MLDSA65PrivateKey, ed25519.Ed25519PrivateKey)


def kid_for_public_key(public_key: Any) -> str:
    """Identificador curto derivado (hash) da chave pública que assina o token."""
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


class OpaqueTokenType:
    """Token opaco: 256 bits aleatórios (secrets.token_urlsafe); não carrega payload.

    `issue` aceita `ttl` por compatibilidade de assinatura com os demais tipos,
    mas o ignora: opaco não embute expiração. `validate` é apenas checagem de
    formato (256 bits) — stateless, sem armazenamento para conferir.
    """

    async def issue(self, payload: Mapping[str, Any], ttl: Optional[int] = None) -> str:
        return secrets.token_urlsafe(32)

    async def issue_api_key(self, prefix: str = 'sk_live_') -> str:
        return prefix + secrets.token_urlsafe(32)

    async def validate(self, token: str) -> Mapping[str, Any]:
        if not isinstance(token, str):
            raise CryptoError('token opaco inválido: esperado 256 bits')
        try:
            raw = b64d(token)
        except Exception as exc:
            raise CryptoError('token opaco inválido: base64url malformado') from exc
        if len(raw) != 32:
            raise CryptoError('token opaco inválido: esperado 256 bits')
        return {'token_type': 'opaque', 'valid': True}


class SignedTokenType:
    """Token assinado: b64url(payload canônico com kid) + '.' + b64url(assinatura).

    Padrão pós-quântico ML-DSA-65 (FIPS 204, ~3 KB por token); Ed25519 aceito
    como alternativa explícita para tokens compactos. Sem signing_key
    configurada, a operação falha com erro explícito (sem fallback). `issue`
    aceita `ttl`: grava `iat`/`exp` no corpo e `validate` rejeita expiração e
    `alg` que não seja o configurado.

    Rotação: `previous_keys` mantém chaves de assinatura anteriores no keyring;
    `validate` seleciona a chave pelo `kid` do corpo durante o período de
    graça. `issue` assina só com a chave corrente.
    """

    def __init__(self, signing_key: Optional[Any], algorithm: str = 'ml-dsa-65',
                 previous_keys: Sequence[Any] = ()) -> None:
        keys: list[Any] = []
        for candidate in (signing_key, *previous_keys):
            if candidate is None:
                continue
            if not isinstance(candidate, _SIGNING_KEY_TYPES):
                raise CryptoError('signing_key deve ser chave privada ML-DSA-65 (padrão) ou Ed25519 explícita')
            keys.append(candidate)
        self._key = keys[0] if keys else None
        self._keyring = {kid_for_public_key(k.public_key()): k for k in keys}
        self._algorithm = algorithm
        self._kid = kid_for_public_key(self._key.public_key()) if self._key is not None else None

    async def issue(self, payload: Mapping[str, Any], ttl: Optional[int] = None) -> str:
        if self._key is None:
            raise CryptoError('signing_key não configurada: emissão de token assinado indisponível (sem fallback silencioso)')
        body: dict[str, Any] = {'alg': self._algorithm, 'kid': self._kid, 'data': dict(payload)}
        if ttl is not None:
            iat = int(time.time())
            body['iat'] = iat
            body['exp'] = iat + ttl
        blob = canonical_json(body)
        return b64e(blob) + '.' + b64e(self._key.sign(blob))

    async def validate(self, token: str) -> Mapping[str, Any]:
        if self._key is None:
            raise CryptoError('signing_key não configurada: validação de token assinado indisponível')
        try:
            body_b64, signature_b64 = token.split('.')
            body = json.loads(b64d(body_b64))
            signature = b64d(signature_b64)
        except Exception as exc:
            raise CryptoError(f'token assinado malformado: {exc}') from exc
        if not isinstance(body, dict):
            raise CryptoError(f'token assinado malformado: corpo não é objeto JSON ({type(body).__name__})')
        key = self._keyring.get(body.get('kid'))
        if key is None:
            raise CryptoError(f'kid desconhecido: {body.get("kid")!r}')
        if body.get('alg') != self._algorithm:
            raise CryptoError(f'alg do corpo divergente do configurado: {body.get("alg")!r}')
        try:
            key.public_key().verify(signature, canonical_json(body))
        except InvalidSignature as exc:
            raise CryptoError('assinatura inválida: token adulterado') from exc
        exp = body.get('exp')
        if exp is not None and (not isinstance(exp, (int, float)) or isinstance(exp, bool)):
            raise CryptoError('exp do corpo do token assinado não é numérico')
        if exp is not None and time.time() > exp:
            raise CryptoError('token assinado expirado')
        if 'data' not in body:
            raise CryptoError('token assinado malformado: corpo sem payload "data"')
        return body['data']


class EncryptedTokenType:
    """Token cifrado: payload em envelope AES-256-GCM (nonce + ciphertext + tag).

    `issue` aceita `ttl`: grava `exp` no corpo do envelope e `validate` rejeita
    expiração.

    Rotação: `previous_keys` mantém chaves anteriores no keyring durante o
    período de graça; `issue` cifra só com a chave corrente.
    """

    def __init__(self, key: bytes, previous_keys: Sequence[bytes] = ()) -> None:
        if len(key) != 32 or any(len(k) != 32 for k in previous_keys):
            raise CryptoError('chave de cifragem deve ter 32 bytes (AES-256)')
        self._aess = [AESGCM(key), *(AESGCM(k) for k in previous_keys)]

    async def issue(self, payload: Mapping[str, Any], ttl: Optional[int] = None) -> str:
        body: dict[str, Any] = {'data': dict(payload)}
        if ttl is not None:
            body['exp'] = int(time.time()) + ttl
        nonce = secrets.token_bytes(12)
        ciphertext = self._aess[0].encrypt(nonce, canonical_json(body), None)
        return b64e(nonce + ciphertext)

    async def validate(self, token: str) -> Mapping[str, Any]:
        raw = b64d(token)
        if len(raw) < 13:
            raise CryptoError('token cifrado malformado')
        body: Any = None
        for i, aes in enumerate(self._aess):
            try:
                body = json.loads(aes.decrypt(raw[:12], raw[12:], None))
                break
            except Exception as exc:
                if i == len(self._aess) - 1:
                    raise CryptoError('token cifrado inválido ou adulterado') from exc
        if not isinstance(body, dict) or 'data' not in body:
            raise CryptoError('token cifrado malformado: envelope sem payload "data"')
        exp = body.get('exp')
        if exp is not None and (not isinstance(exp, (int, float)) or isinstance(exp, bool)):
            raise CryptoError('exp do envelope do token cifrado não é numérico')
        if exp is not None and time.time() > exp:
            raise CryptoError('token cifrado expirado')
        return body['data']


class TokenFactory(AbstractTokenFactory):
    """Delega emissão/validação ao tipo registrado no Group lazy `crypto.token_type`,
    resolvendo cada tipo sob demanda no contexto (lazy de verdade)."""

    def __init__(self, context: Any) -> None:
        self._context = context

    def _resolve(self, token_type: str) -> Any:
        name = f'crypto.token_type:{token_type}'
        if not self._context.has(name):
            raise CryptoError(f'tipo de token desconhecido: {token_type!r}')
        return self._context.get(name)

    async def issue(self, token_type: str, payload: Mapping[str, Any], ttl: Optional[int] = None) -> str:
        return await self._resolve(token_type).issue(payload, ttl=ttl)

    async def validate(self, token_type: str, token: str) -> Mapping[str, Any]:
        return await self._resolve(token_type).validate(token)

    async def issue_api_key(self, prefix: str = 'sk_live_') -> str:
        return await self._resolve('opaque').issue_api_key(prefix)
