from __future__ import annotations

from typing import Any, Optional, Sequence

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from logos_cdi.application import AbstractModule
from logos_cdi.builder import ContextBuilder
from logos_cdi.references import Reference

from logos_crypto.errors import CryptoError

_SIGNING_KEY_TYPES = (MLDSA65PrivateKey, ed25519.Ed25519PrivateKey)


class CryptoModule(AbstractModule):
    """Registra, de forma declarativa, os serviços criptográficos do logos-crypto.

    O `secret_key` é encapsulado: nunca vira recurso do contexto (não existe
    `crypto.secret_key` e nenhum `context.get` o alcança) e não sobrevive à
    construção — as sub-chaves são derivadas no `__init__` (HKDF com info
    distinto por serviço: crypto.ephemeral, crypto.csrf, crypto.transaction,
    ...) e a mestra é descartada. Cada serviço recebe só a sua sub-chave.
    Erros de configuração falham na composição, sem fallback silencioso.

    Rotação: `previous_keys`/`previous_signing_keys` mantêm as chaves
    anteriores no keyring durante o período de graça (>= ttl máximo dos
    artefatos) — tokens e registros emitidos antes da rotação continuam
    validando; emissão usa só as chaves correntes. No vault, `needs_rekey`
    sinaliza registros com KEK antiga para re-selar no acesso.
    """

    def __init__(self, secret_key: bytes, signing_key: Optional[bytes] = None,
                 previous_keys: Optional[Sequence[bytes]] = None,
                 previous_signing_keys: Optional[Sequence[bytes]] = None,
                 csrf_window_seconds: int = 900, ephemeral_ttl: int = 300,
                 grant_ttl: int = 300) -> None:
        super().__init__()
        if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) < 32:
            raise CryptoError('secret_key deve ser bytes com >= 32 bytes (256 bits)')
        previous = [bytes(k) for k in (previous_keys or ())]
        if any(len(k) < 32 for k in previous):
            raise CryptoError('previous_keys devem ser bytes com >= 32 bytes (período de graça da rotação)')
        previous_signing = [self._parse_signing_key(k) for k in (previous_signing_keys or ())]
        self._signing_key = self._parse_signing_key(signing_key) if signing_key is not None else None
        if not isinstance(csrf_window_seconds, int) or csrf_window_seconds < 1:
            raise CryptoError('csrf_window_seconds deve ser int >= 1')
        if not isinstance(ephemeral_ttl, int) or ephemeral_ttl < 1:
            raise CryptoError('ephemeral_ttl deve ser int >= 1')
        if not isinstance(grant_ttl, int) or grant_ttl < 1:
            raise CryptoError('grant_ttl deve ser int >= 1')
        self._csrf_window_seconds = csrf_window_seconds
        self._ephemeral_ttl = ephemeral_ttl
        self._grant_ttl = grant_ttl
        self._subkeys = {info: self._hkdf(bytes(secret_key), info) for info in self._SUBKEY_INFOS}
        self._previous_subkeys = {info: [self._hkdf(pk, info) for pk in previous]
                                  for info in self._SUBKEY_INFOS}
        self._previous_signing_keys = previous_signing

    _SUBKEY_INFOS = ('crypto.token.encrypted', 'crypto.ephemeral', 'crypto.transaction',
                     'crypto.csrf', 'crypto.vault', 'crypto.vault.kek', 'crypto.grants')

    @staticmethod
    def _parse_signing_key(signing_key: bytes) -> Any:
        try:
            key = serialization.load_der_private_key(bytes(signing_key), password=None)
        except Exception as exc:
            raise CryptoError(f'signing_key não parseável como chave privada DER: {exc}') from exc
        if not isinstance(key, _SIGNING_KEY_TYPES):
            raise CryptoError('signing_key deve ser ML-DSA-65 (padrão, pós-quântico) ou Ed25519 (alternativa explícita)')
        return key

    @staticmethod
    def _hkdf(secret: bytes, info: str) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=info.encode('utf-8')).derive(secret)

    def _derive(self, info: str) -> bytes:
        return self._subkeys[info]

    def define_context(self, context: Any) -> Any:
        return (
            ContextBuilder(context)
            .add_group('crypto.token_type', r'crypto\.token_type\:(?P<name>.*)', lazy=True)
            .add_service('crypto.token_type:opaque', 'logos_crypto.tokens.OpaqueTokenType', {})
            .add_service('crypto.token_type:signed', 'logos_crypto.tokens.SignedTokenType',
                         {'signing_key': self._signing_key, 'previous_keys': self._previous_signing_keys})
            .add_service('crypto.token_type:encrypted', 'logos_crypto.tokens.EncryptedTokenType',
                         {'key': self._derive('crypto.token.encrypted'),
                          'previous_keys': self._previous_subkeys['crypto.token.encrypted']})
            .add_service('crypto.token_factory', 'logos_crypto.tokens.TokenFactory',
                         {'context': Reference('context')})
            .add_service('crypto.ephemeral', 'logos_crypto.ephemeral.EphemeralTokenService',
                         {'key': self._derive('crypto.ephemeral'), 'default_ttl': self._ephemeral_ttl,
                          'previous_keys': self._previous_subkeys['crypto.ephemeral']})
            .add_class('crypto.transaction', 'logos_crypto.transaction.TransactionSigner')
            .add_parameter('crypto.transaction.options',
                           {'key': self._derive('crypto.transaction'),
                            'previous_keys': self._previous_subkeys['crypto.transaction']})
            .add_service('crypto.csrf', 'logos_crypto.csrf.CsrfService',
                         {'key': self._derive('crypto.csrf'), 'window_seconds': self._csrf_window_seconds,
                          'previous_keys': self._previous_subkeys['crypto.csrf']})
            .add_group('crypto.hasher_type', r'crypto\.hasher_type\:(?P<name>.*)', lazy=True)
            .add_class('crypto.hasher_type:scrypt', 'logos_crypto.password.ScryptHasher')
            .add_class('crypto.hasher_type:pbkdf2', 'logos_crypto.password.Pbkdf2Hasher')
            .add_service('crypto.vault', 'logos_crypto.vault.VaultService',
                         {'key': self._derive('crypto.vault'), 'kek': self._derive('crypto.vault.kek'),
                          'previous_keks': self._previous_subkeys['crypto.vault.kek'],
                          'previous_blind_keys': self._previous_subkeys['crypto.vault']})
            .add_service('crypto.grants', 'logos_crypto.grants.GrantService',
                         {'key': self._derive('crypto.grants'), 'default_ttl': self._grant_ttl,
                          'previous_keys': self._previous_subkeys['crypto.grants']})
            .build()
        )
