"""Exemplo de rotação de chave mestra com período de graça (keyring) no logos-crypto.

Cenário: o balancer/plano de controle entrega uma nova `secret_key` (e uma nova
`signing_key` ML-DSA) a todos os servidores a cada X. Os artefatos emitidos
antes da rotação — tokens CSRF, efêmeros, cifrados, assinados e registros do
vault — precisam continuar validando durante a janela de graça (>= ttl máximo
dos artefatos). O registro do vault re-selado no acesso ganha `kid` novo.

Como rodar:

    uv run examples/keyring_rotation.py
"""

from __future__ import annotations

import asyncio
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from logos_cdi.application import Application

from logos_crypto import CryptoModule


def make_signing_key_der() -> bytes:
    key = MLDSA65PrivateKey.generate()
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def make_app(secret: bytes, signing: bytes, previous: list[bytes] = (),
             previous_signing: list[bytes] = ()) -> Application:
    """Servidor com a chave corrente e, opcionalmente, o keyring de graça."""
    return Application(modules=[CryptoModule(
        secret_key=secret, signing_key=signing,
        previous_keys=list(previous), previous_signing_keys=list(previous_signing))])


async def main() -> None:
    old_secret, new_secret = secrets.token_bytes(32), secrets.token_bytes(32)
    old_signing, new_signing = make_signing_key_der(), make_signing_key_der()

    print('== antes da rotação: servidor com a chave antiga ==')
    before = make_app(old_secret, old_signing)
    csrf_token = await before.get('crypto.csrf').generate('form:transfer', session_id='sess-1')
    signed = await before.get('crypto.token_factory').issue('signed', {'sub': 'user-1'}, ttl=900)
    record = await before.get('crypto.vault').seal('psp:order_1', b'token-psp', aad=b'order:1')
    print(f'csrf emitido: {csrf_token[:24]}...')
    print(f'signed emitido (kid antigo no corpo)')
    print(f'vault selado: kid={record["kid"]} blind_index={record["blind_index"][:12]}...')

    print()
    print('== rotação: mesma chave nova em TODOS os nós, anteriores no keyring ==')
    after = make_app(new_secret, new_signing,
                     previous=[old_secret], previous_signing=[old_signing])

    ok = await after.get('crypto.csrf').validate(csrf_token, 'form:transfer', session_id='sess-1')
    print(f'csrf da chave antiga valida na graça: {ok}')

    payload = await after.get('crypto.token_factory').validate('signed', signed)
    print(f'signed da chave antiga valida na graça: {payload}')

    plaintext = await after.get('crypto.vault').open('psp:order_1', record, aad=b'order:1')
    print(f'registro do vault com KEK antiga abre: {plaintext!r}')
    print(f'registro precisa de re-seal (kid antigo): {after.get("crypto.vault").needs_rekey(record)}')

    print()
    print('== re-seal on-access: grava de volta com a KEK corrente ==')
    record = await after.get('crypto.vault').seal('psp:order_1', plaintext, aad=b'order:1')
    reopened = await after.get('crypto.vault').open('psp:order_1', record, aad=b'order:1')
    print(f'novo kid={record["kid"]}, ainda abre: {reopened!r}')
    print(f'registro migrado: {not after.get("crypto.vault").needs_rekey(record)}')

    print()
    print('== nó novo sem keyring (ex.: subiu depois da graça) rejeita a chave antiga ==')
    fresh = make_app(new_secret, new_signing)
    still_valid = await fresh.get('crypto.csrf').validate(csrf_token, 'form:transfer', session_id='sess-1')
    print(f'csrf antigo sem previous_keys: {still_valid}')


if __name__ == '__main__':
    asyncio.run(main())
