from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from logos_crypto.abstract import AbstractVault
from logos_crypto.errors import CryptoError
from logos_crypto.util import b64d, b64e

_WRAPPED_DEK_AAD = b'crypto.vault.wrapped_dek:v1'


class VaultService(AbstractVault):
    """Envelope encryption à prova de dump de banco (LGPD, credenciais de PSP).

    Cada credencial é selada com uma DEK própria (derivada por HKDF da KEK com
    info por credential_id); a DEK vai embrulhada (wrapped) pela KEK, que existe
    apenas no runtime — nunca é persistida. O envelope cifra com AAD
    `crypto.vault.envelope:v1\\x00<credential_id>\\x00<aad>`: troca de registro
    entre credenciais (ou de linhas inteiras) falha na decriptação. O registro
    no banco carrega só {envelope, wrapped_dek, blind_index, kid}: um dump não
    reconstrói nenhuma chave e não abre nenhum envelope. Criptografia na
    aplicação (antes do INSERT), não TDE/pgcrypto.

    Rotação: `previous_keks`/`previous_blind_keys` mantêm as KEKs/blind keys
    anteriores no keyring; `open` seleciona a KEK pelo `kid` do registro e o
    blind index é conferido contra qualquer chave do keyring — registros selados
    antes da rotação continuam abrindo. `needs_rekey(record)` sinaliza registro
    com KEK antiga: no acesso, re-selar com `seal` e persistir (o `kid` novo
    marca a migração). Fora de escopo: PAN/CVV — cartões são tokenizados no PSP;
    o vault não é solução PCI-DSS.
    """

    def __init__(self, key: bytes, kek: bytes, previous_keks: Sequence[bytes] = (),
                 previous_blind_keys: Sequence[bytes] = ()) -> None:
        if len(key) != 32 or len(kek) != 32 or any(len(k) != 32 for k in previous_keks) \
                or any(len(k) != 32 for k in previous_blind_keys):
            raise CryptoError('chaves do vault (blind index e KEK) devem ter 32 bytes')
        self._blind_keys = [key, *previous_blind_keys]
        self._kek = kek
        self._kek_aes = AESGCM(kek)
        self._kid = hashlib.sha256(kek).hexdigest()[:16]
        self._keks: dict[str, bytes] = {self._kid: kek}
        for previous in previous_keks:
            kid = hashlib.sha256(previous).hexdigest()[:16]
            if kid in self._keks:
                raise CryptoError('keyring do vault com KEKs duplicadas')
            self._keks[kid] = previous

    def _dek(self, kek: bytes, credential_id: str) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=f'crypto.vault.dek:{credential_id}'.encode('utf-8')).derive(kek)

    def _envelope_aad(self, credential_id: str, aad: bytes) -> bytes:
        return b'crypto.vault.envelope:v1\x00' + credential_id.encode('utf-8') + b'\x00' + aad

    def blind_index(self, credential_id: str) -> str:
        """Índice cego determinístico (HMAC) com a chave corrente: busca exata por
        credential_id no banco sem revelar o valor e sem cifração determinística
        do dado. Na busca pós-rotação, indexar também com as previous_blind_keys
        até migrar os registros."""
        return b64e(hmac.new(self._blind_keys[0], credential_id.encode('utf-8'), hashlib.sha256).digest())

    def needs_rekey(self, record: Mapping[str, Any]) -> bool:
        """True quando o registro foi selado com KEK anterior à corrente:
        no acesso, re-selar com `seal` e persistir."""
        return record.get('kid') != self._kid

    async def seal(self, credential_id: str, plaintext: bytes, aad: bytes = b'') -> dict:
        dek = self._dek(self._kek, credential_id)
        nonce = secrets.token_bytes(12)
        envelope = AESGCM(dek).encrypt(nonce, plaintext, self._envelope_aad(credential_id, aad))
        wnonce = secrets.token_bytes(12)
        wrapped_dek = self._kek_aes.encrypt(wnonce, dek, _WRAPPED_DEK_AAD)
        return {
            'v': 1,
            'kid': self._kid,
            'envelope': b64e(nonce + envelope),
            'wrapped_dek': b64e(wnonce + wrapped_dek),
            'blind_index': self.blind_index(credential_id),
        }

    async def open(self, credential_id: str, record: Mapping[str, Any], aad: bytes = b'') -> bytes:
        try:
            if record.get('v') != 1:
                raise CryptoError(f'versão de registro do vault desconhecida: {record.get("v")!r}')
            kid = record.get('kid')
            if kid not in self._keks:
                raise CryptoError(f'kid do registro do vault não corresponde a nenhuma KEK do keyring: {kid!r}')
            if not any(b64e(hmac.new(k, credential_id.encode('utf-8'), hashlib.sha256).digest())
                       == record.get('blind_index') for k in self._blind_keys):
                raise CryptoError('blind_index divergente: registro não pertence a esta credencial (troca de linhas inteira)')
            wrapped = b64d(record['wrapped_dek'])
            envelope = b64d(record['envelope'])
            kek = self._keks[kid]
            dek = self._kek_aes.decrypt(wrapped[:12], wrapped[12:], _WRAPPED_DEK_AAD) \
                if kid == self._kid else AESGCM(kek).decrypt(wrapped[:12], wrapped[12:], _WRAPPED_DEK_AAD)
            return AESGCM(dek).decrypt(envelope[:12], envelope[12:], self._envelope_aad(credential_id, aad))
        except CryptoError:
            raise
        except Exception as exc:
            raise CryptoError('registro do vault inválido ou adulterado (AAD divergente, troca de linhas ou envelope corrompido)') from exc
