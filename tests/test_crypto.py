import secrets
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from logos_cdi.application import Application

from logos_crypto import CryptoModule
from logos_crypto.errors import CryptoError
from logos_crypto.password import Pbkdf2Hasher, ScryptHasher
from logos_crypto.transaction import TransactionSigner

SECRET = secrets.token_bytes(32)


def make_signing_key_der() -> bytes:
    key = MLDSA65PrivateKey.generate()
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


@pytest.fixture
def app() -> Application:
    return Application(modules=[CryptoModule(secret_key=SECRET, signing_key=make_signing_key_der())])


def tamper(token: str) -> str:
    return token[:-2] + ('AA' if not token.endswith('AA') else 'BB')


# --- Container / composição ---

def test_module_registra_servicos(app):
    for name in ('crypto.token_factory', 'crypto.token_type', 'crypto.ephemeral',
                 'crypto.transaction', 'crypto.transaction.options', 'crypto.csrf',
                 'crypto.hasher_type', 'crypto.vault', 'crypto.grants'):
        assert app.has(name), name
    assert set(app.get('crypto.hasher_type').keys()) == {'scrypt', 'pbkdf2'}
    assert set(app.get('crypto.token_type').keys()) == {'opaque', 'signed', 'encrypted'}


def test_secret_nunca_entra_no_contexto(app):
    assert not app.has('crypto.secret_key')
    assert not app.has('secret_key')
    assert all('secret' not in name for name in app.resources())


def test_secret_fraco_falha_na_construcao():
    with pytest.raises(CryptoError):
        CryptoModule(secret_key=b'curto')


def test_signing_key_invalida_falha_na_construcao():
    with pytest.raises(CryptoError):
        CryptoModule(secret_key=SECRET, signing_key=b'nao-e-uma-chave')


# --- TokenFactory ---

async def test_token_opaque_roundtrip(app):
    factory = app.get('crypto.token_factory')
    token = await factory.issue('opaque', {'sub': 'user-1'})
    assert (await factory.validate('opaque', token))['valid'] is True
    api_key = await factory.issue_api_key()
    assert api_key.startswith('sk_live_')


async def test_token_signed_mldsa_roundtrip_e_adulteracao(app):
    factory = app.get('crypto.token_factory')
    token = await factory.issue('signed', {'sub': 'user-1', 'roles': ['admin']})
    assert await factory.validate('signed', token) == {'sub': 'user-1', 'roles': ['admin']}
    with pytest.raises(CryptoError):
        await factory.validate('signed', tamper(token))


async def test_token_encrypted_roundtrip_e_adulteracao(app):
    factory = app.get('crypto.token_factory')
    token = await factory.issue('encrypted', {'pan_token': 'tok_123'})
    assert await factory.validate('encrypted', token) == {'pan_token': 'tok_123'}
    with pytest.raises(CryptoError):
        await factory.validate('encrypted', tamper(token))


async def test_token_signed_sem_signing_key_falha_explicito():
    app = Application(modules=[CryptoModule(secret_key=SECRET)])
    factory = app.get('crypto.token_factory')
    with pytest.raises(CryptoError):
        await factory.issue('signed', {'sub': 'x'})


async def test_token_type_desconhecido(app):
    factory = app.get('crypto.token_factory')
    with pytest.raises(CryptoError):
        await factory.issue('inexistente', {})


# --- EphemeralTokenService ---

async def test_ephemeral_roundtrip_expiracao_adulteracao(app):
    service = app.get('crypto.ephemeral')
    token = await service.issue({'order': 'order_1'}, ttl=60)
    assert await service.validate(token) == {'order': 'order_1'}
    with pytest.raises(CryptoError, match='expirado'):
        await service.validate(await service.issue({'x': 1}, ttl=0))
    with pytest.raises(CryptoError):
        await service.validate(tamper(token))


async def test_ephemeral_aad_divergente_rejeita(app):
    service = app.get('crypto.ephemeral')
    token = await service.issue({'order': 'order_1'}, aad=b'ctx-a')
    assert await service.validate(token, aad=b'ctx-a') == {'order': 'order_1'}
    with pytest.raises(CryptoError):
        await service.validate(token, aad=b'ctx-b')


# --- TransactionSigner ---

async def test_transaction_sign_verify(app):
    signer_cls = app.get('crypto.transaction')
    signer = signer_cls(**app.get('crypto.transaction.options'))
    payload = {'amount': 1990, 'currency': 'BRL', 'idempotency_key': 'order_1'}
    signature = await signer.sign(payload)
    assert await signer.verify(payload, signature) is True
    assert await signer.verify({'amount': 1991, 'currency': 'BRL', 'idempotency_key': 'order_1'}, signature) is False
    other = TransactionSigner(secrets.token_bytes(32))
    assert await other.verify(payload, signature) is False


# --- CsrfService ---

async def test_csrf_dentro_da_janela(app):
    csrf = app.get('crypto.csrf')
    token = await csrf.generate('form:login', session_id='sess-1')
    assert await csrf.validate(token, 'form:login') is True


async def test_csrf_escopo_errado_e_adulteracao(app):
    csrf = app.get('crypto.csrf')
    token = await csrf.generate('form:login')
    assert await csrf.validate(token, 'form:outro') is False
    assert await csrf.validate(tamper(token), 'form:login') is False


async def test_csrf_fora_da_janela(app, monkeypatch):
    import logos_crypto.csrf as csrf_module
    csrf = app.get('crypto.csrf')
    token = await csrf.generate('form:login')
    real_time = time.time
    monkeypatch.setattr(csrf_module.time, 'time', lambda: real_time() + 10_000)
    assert await csrf.validate(token, 'form:login') is False


# --- PasswordHasher ---

async def test_scrypt_hash_verify_needs_rehash():
    hasher = ScryptHasher()
    hashed = await hasher.hash('senha-segura')
    assert hashed.startswith('scrypt$')
    assert await hasher.verify('senha-segura', hashed) is True
    assert await hasher.verify('senha-errada', hashed) is False
    assert hasher.needs_rehash(hashed) is False
    antigo = 'scrypt$1024$8$1$AAAA$BBBB'
    assert hasher.needs_rehash(antigo) is True
    assert hasher.needs_rehash('formato-invalido') is True


async def test_pbkdf2_hash_verify_needs_rehash():
    hasher = Pbkdf2Hasher()
    hashed = await hasher.hash('senha-segura')
    assert hashed.startswith('pbkdf2_sha256$600000$')
    assert await hasher.verify('senha-segura', hashed) is True
    assert await hasher.verify('senha-errada', hashed) is False
    hash_fraco = await Pbkdf2Hasher(iterations=1000).hash('senha-segura')
    assert hasher.needs_rehash(hash_fraco) is True
    assert hasher.needs_rehash(hashed) is False


async def test_hasher_group_no_container(app):
    group = app.get('crypto.hasher_type')
    scrypt_cls = group['scrypt'].get(app, 'crypto.hasher_type:scrypt')
    assert isinstance(scrypt_cls(**{}), ScryptHasher)


# --- Vault (KEK/DEK) ---

async def test_vault_seal_open_roundtrip(app):
    vault = app.get('crypto.vault')
    record = await vault.seal('psp:order_1', b'token-psp-secreto', aad=b'order:1')
    assert set(record) == {'v', 'kid', 'envelope', 'wrapped_dek', 'blind_index'}
    assert await vault.open('psp:order_1', record, aad=b'order:1') == b'token-psp-secreto'


async def test_vault_aad_divergente_adulteracao_e_troca_de_linhas(app):
    vault = app.get('crypto.vault')
    record = await vault.seal('psp:order_1', b'dado', aad=b'order:1')
    with pytest.raises(CryptoError):
        await vault.open('psp:order_1', record, aad=b'order:2')
    corrompido = dict(record, envelope=tamper(record['envelope']))
    with pytest.raises(CryptoError):
        await vault.open('psp:order_1', corrompido, aad=b'order:1')
    outro = await vault.seal('psp:order_2', b'outro-dado', aad=b'order:2')
    trocado = dict(record, wrapped_dek=outro['wrapped_dek'])
    with pytest.raises(CryptoError):
        await vault.open('psp:order_1', trocado, aad=b'order:1')


async def test_vault_dek_isolada_por_credencial_e_blind_index(app):
    vault = app.get('crypto.vault')
    rec_a = await vault.seal('cred:a', b'AAA')
    rec_b = await vault.seal('cred:b', b'BBB')
    trocado = dict(rec_a, envelope=rec_b['envelope'])
    with pytest.raises(CryptoError):
        await vault.open('cred:a', trocado)
    assert vault.blind_index('cred:a') == vault.blind_index('cred:a')
    assert vault.blind_index('cred:a') != vault.blind_index('cred:b')


# --- Grants ---

async def test_grant_roundtrip_binding_e_escopo(app):
    grants = app.get('crypto.grants')
    payload = {'scopes': ['order:read', 'order:write'], 'scope': {'order_key': 'order_1'}, 'order_key': 'order_1'}
    grant = await grants.issue(payload, 'fp-admin', ttl=60)
    assert await grants.validate(grant, 'fp-admin') == payload
    with pytest.raises(CryptoError):
        await grants.validate(grant, 'fp-worker')
    with pytest.raises(CryptoError, match='expirado'):
        await grants.validate(await grants.issue(payload, 'fp-admin', ttl=0), 'fp-admin')
    sub = await grants.attenuate(payload, ['order:read'])
    assert sub == {'scopes': ['order:read'], 'parent': payload}


async def test_grant_attenuate_so_restringe_nunca_expande(app):
    grants = app.get('crypto.grants')
    payload = {'scopes': ['order:read', 'order:write'], 'order_key': 'order_1'}

    sub = await grants.attenuate(payload, ['order:read'])
    assert sub == {'scopes': ['order:read'], 'parent': payload}

    sub = await grants.attenuate(payload, ['order:read', 'order:write'])
    assert sub['scopes'] == ['order:read', 'order:write']

    with pytest.raises(CryptoError, match='ausentes no grant pai'):
        await grants.attenuate(payload, ['order:read', 'admin:root'])

    with pytest.raises(CryptoError, match='list\\[str\\]'):
        await grants.attenuate({'order_key': 'order_1'}, ['order:read'])

    with pytest.raises(CryptoError, match='list\\[str\\]'):
        await grants.attenuate(payload, 'order:read')

    with pytest.raises(CryptoError, match='list\\[str\\]'):
        await grants.attenuate(payload, ['order:read', 42])
