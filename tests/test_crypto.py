import binascii
import hashlib
import hmac
import secrets
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from logos_cdi.application import Application

from logos_crypto import CryptoModule
from logos_crypto.csrf import CsrfService
from logos_crypto.ephemeral import EphemeralTokenService
from logos_crypto.errors import CryptoError
from logos_crypto.password import Pbkdf2Hasher, ScryptHasher
from logos_crypto.transaction import TransactionSigner
from logos_crypto.tokens import EncryptedTokenType
from logos_crypto.util import b64d, b64e, canonical_json
from logos_crypto.vault import VaultService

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


def test_mestra_e_descartada_do_modulo():
    module = CryptoModule(secret_key=SECRET, signing_key=make_signing_key_der())

    def deep_contains(value: object, target: bytes) -> bool:
        if isinstance(value, bytes):
            return value == target
        if isinstance(value, (list, tuple, set, frozenset)):
            return any(deep_contains(v, target) for v in value)
        if isinstance(value, dict):
            return any(deep_contains(k, target) or deep_contains(v, target) for k, v in value.items())
        return False

    for value in vars(module).values():
        assert not deep_contains(value, SECRET)


def test_secret_fraco_falha_na_construcao():
    with pytest.raises(CryptoError):
        CryptoModule(secret_key=b'curto')


def test_signing_key_invalida_falha_na_construcao():
    with pytest.raises(CryptoError):
        CryptoModule(secret_key=SECRET, signing_key=b'nao-e-uma-chave')


def test_modulo_config_invalida_falha_na_construcao():
    with pytest.raises(CryptoError, match='csrf_window_seconds'):
        CryptoModule(secret_key=SECRET, csrf_window_seconds=0)
    with pytest.raises(CryptoError, match='ephemeral_ttl'):
        CryptoModule(secret_key=SECRET, ephemeral_ttl=-1)
    with pytest.raises(CryptoError, match='grant_ttl'):
        CryptoModule(secret_key=SECRET, grant_ttl=0)


def test_servico_config_invalida_falha_na_construcao():
    key = secrets.token_bytes(32)
    with pytest.raises(CryptoError):
        ScryptHasher(n=1)
    with pytest.raises(CryptoError):
        ScryptHasher(dklen=16)
    with pytest.raises(CryptoError):
        Pbkdf2Hasher(iterations=0)
    with pytest.raises(CryptoError):
        Pbkdf2Hasher(dklen=16)
    with pytest.raises(CryptoError):
        CsrfService(key, window_seconds=0)
    with pytest.raises(CryptoError):
        EphemeralTokenService(key, default_ttl=0)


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


async def test_token_signed_com_ttl_expira(app):
    factory = app.get('crypto.token_factory')
    token = await factory.issue('signed', {'sub': 'user-1'}, ttl=60)
    assert await factory.validate('signed', token) == {'sub': 'user-1'}
    with pytest.raises(CryptoError, match='expirado'):
        await factory.validate('signed', await factory.issue('signed', {'sub': 'x'}, ttl=0))


async def test_token_encrypted_com_ttl_expira(app):
    factory = app.get('crypto.token_factory')
    token = await factory.issue('encrypted', {'pan_token': 'tok_1'}, ttl=60)
    assert await factory.validate('encrypted', token) == {'pan_token': 'tok_1'}
    with pytest.raises(CryptoError, match='expirado'):
        await factory.validate('encrypted', await factory.issue('encrypted', {'x': 1}, ttl=0))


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


async def test_ephemeral_sem_exp_valido_rejeita():
    key = secrets.token_bytes(32)
    service = EphemeralTokenService(key)

    def forge(envelope: dict) -> str:
        nonce = secrets.token_bytes(12)
        return b64e(nonce + AESGCM(key).encrypt(nonce, canonical_json(envelope), None))

    with pytest.raises(CryptoError):
        await service.validate(forge({'data': {'x': 1}, 'jti': 'j1'}))
    with pytest.raises(CryptoError):
        await service.validate(forge({'data': {'x': 1}, 'exp': 'nao-numerico', 'jti': 'j1'}))
    with pytest.raises(CryptoError):
        await service.validate(forge(['a', 'b']))
    with pytest.raises(CryptoError):
        await service.validate(forge({'exp': 9_999_999_999, 'jti': 'j1'}))


async def test_token_corpo_nao_objeto_ou_sem_data(app):
    factory = app.get('crypto.token_factory')
    lista = b64e(canonical_json([1, 2])) + '.' + b64e(b'sig')
    with pytest.raises(CryptoError, match='não é objeto'):
        await factory.validate('signed', lista)
    encrypted = EncryptedTokenType(secrets.token_bytes(32))

    def forge_ciph(body: object) -> str:
        nonce = secrets.token_bytes(12)
        return b64e(nonce + encrypted._aess[0].encrypt(nonce, canonical_json(body), None))

    with pytest.raises(CryptoError, match='"data"'):
        await encrypted.validate(forge_ciph('texto-solto'))
    with pytest.raises(CryptoError, match='"data"'):
        await encrypted.validate(forge_ciph({'sem': 1}))


async def test_token_opaco_malformado_cripto_error(app):
    factory = app.get('crypto.token_factory')
    with pytest.raises(CryptoError):
        await factory.validate('opaque', 'çá??')
    with pytest.raises(CryptoError):
        await factory.validate('opaque', None)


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


async def test_transaction_payload_nao_serializavel():
    signer = TransactionSigner(secrets.token_bytes(32))
    payload = {'a': 1, 1: 'b'}
    with pytest.raises(CryptoError, match='serializ'):
        await signer.sign(payload)
    assert await signer.verify(payload, 'QQ') is False


# --- CsrfService ---

async def test_csrf_dentro_da_janela(app):
    csrf = app.get('crypto.csrf')
    token = await csrf.generate('form:login', session_id='sess-1')
    assert await csrf.validate(token, 'form:login', session_id='sess-1') is True


async def test_csrf_binding_bidirecional(app):
    csrf = app.get('crypto.csrf')
    token_com = await csrf.generate('form:login', session_id='sess-1')
    token_sem = await csrf.generate('form:login')
    assert await csrf.validate(token_com, 'form:login', session_id='sess-1') is True
    assert await csrf.validate(token_com, 'form:login') is False
    assert await csrf.validate(token_com, 'form:login', session_id='sess-2') is False
    assert await csrf.validate(token_sem, 'form:login', session_id='sess-1') is False


async def test_csrf_ts_nao_numerico_rejeitado():
    key = secrets.token_bytes(32)
    csrf = CsrfService(key)
    payload = {'scope': 'form:login', 'ts': 'nao-numerico', 'nonce': 'n1'}
    blob = canonical_json(payload)
    mac = hmac.new(key, blob, hashlib.sha256).digest()
    token = b64e(blob) + '.' + b64e(mac)
    assert await csrf.validate(token, 'form:login') is False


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


async def test_hasher_rejeita_params_acima_do_configurado():
    hasher = ScryptHasher(n=2**14)
    hashed = await hasher.hash('senha-segura')
    _, _, _, _, salt_b64, dk_b64 = hashed.split('$')
    acima = f'scrypt${2**15}$8$1${salt_b64}${dk_b64}'
    assert await hasher.verify('senha-segura', acima) is False
    abaixo_piso = f'scrypt$1$0$0${salt_b64}${dk_b64}'
    assert await hasher.verify('senha-segura', abaixo_piso) is False
    pbkdf2 = Pbkdf2Hasher(iterations=600_000)
    pbkdf2_hashed = await pbkdf2.hash('senha-segura')
    _, _, p_salt, p_dk = pbkdf2_hashed.split('$')
    p_acima = f'pbkdf2_sha256$700000${p_salt}${p_dk}'
    assert await pbkdf2.verify('senha-segura', p_acima) is False
    assert pbkdf2.needs_rehash(p_acima) is False


async def test_hasher_rejeita_digest_curto():
    scrypt = ScryptHasher()
    parts = (await scrypt.hash('senha-segura')).split('$')
    curto = f'scrypt${parts[1]}${parts[2]}${parts[3]}${parts[4]}${b64e(b"curto")}'
    assert await scrypt.verify('senha-segura', curto) is False
    pbkdf2 = Pbkdf2Hasher()
    p = (await pbkdf2.hash('senha-segura')).split('$')
    p_curto = f'pbkdf2_sha256${p[1]}${p[2]}${b64e(b"curto")}'
    assert await pbkdf2.verify('senha-segura', p_curto) is False


def test_b64d_estrito():
    assert b64d('QQ') == b'A'
    for invalid in ('a=b', 'A' * 5 + '=', 'çá', 'A?B', 'A' + '=' * 3):
        with pytest.raises(binascii.Error):
            b64d(invalid)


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


async def test_vault_troca_de_linha_inteira(app):
    vault = app.get('crypto.vault')
    record = await vault.seal('psp:order_1', b'dado-a')
    outro = await vault.seal('psp:order_2', b'dado-b')
    with pytest.raises(CryptoError):
        await vault.open('psp:order_1', outro)
    with pytest.raises(CryptoError):
        await vault.open('psp:order_2', record)


async def test_vault_kid_e_v_no_open(app):
    vault = app.get('crypto.vault')
    record = await vault.seal('psp:order_1', b'dado')
    with pytest.raises(CryptoError):
        await vault.open('psp:order_1', dict(record, v=2))
    with pytest.raises(CryptoError):
        await vault.open('psp:order_1', dict(record, kid='kid-falso'))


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

    with pytest.raises(CryptoError, match='serializ'):
        await grants.attenuate({'scopes': ['order:read'], 'meta': {1, 2}}, ['order:read'])

    with pytest.raises(CryptoError, match='vazio'):
        await grants.attenuate(payload, [])


async def test_grant_fingerprint_vazio_rejeitado(app):
    grants = app.get('crypto.grants')
    with pytest.raises(CryptoError, match='fingerprint'):
        await grants.issue({'scopes': ['order:read']}, '')
    grant = await grants.issue({'scopes': ['order:read']}, 'fp-admin')
    with pytest.raises(CryptoError, match='fingerprint'):
        await grants.validate(grant, '')


# --- Keyring / rotação com período de graça ---

SECRET_OLD = secrets.token_bytes(32)
SECRET_NEW = secrets.token_bytes(32)
SIGNING_OLD = make_signing_key_der()
SIGNING_NEW = make_signing_key_der()


def make_rotated_app() -> Application:
    return Application(modules=[CryptoModule(
        secret_key=SECRET_NEW, signing_key=SIGNING_NEW,
        previous_keys=[SECRET_OLD], previous_signing_keys=[SIGNING_OLD])])


async def test_keyring_grace_valida_tokens_da_chave_anterior():
    app_old = Application(modules=[CryptoModule(secret_key=SECRET_OLD, signing_key=SIGNING_OLD)])
    app_new = make_rotated_app()
    csrf_old = await app_old.get('crypto.csrf').generate('form:login', session_id='sess-1')
    assert await app_new.get('crypto.csrf').validate(csrf_old, 'form:login', session_id='sess-1') is True
    ephemeral_old = await app_old.get('crypto.ephemeral').issue({'order': 'order_1'}, ttl=60)
    assert await app_new.get('crypto.ephemeral').validate(ephemeral_old) == {'order': 'order_1'}
    encrypted_old = await app_old.get('crypto.token_factory').issue('encrypted', {'pan_token': 'tok_1'}, ttl=60)
    assert await app_new.get('crypto.token_factory').validate('encrypted', encrypted_old) == {'pan_token': 'tok_1'}
    signed_old = await app_old.get('crypto.token_factory').issue('signed', {'sub': 'user-1'}, ttl=60)
    assert await app_new.get('crypto.token_factory').validate('signed', signed_old) == {'sub': 'user-1'}


async def test_keyring_sem_previous_rejeita_token_da_chave_anterior():
    app_old = Application(modules=[CryptoModule(secret_key=SECRET_OLD)])
    app_new = Application(modules=[CryptoModule(secret_key=SECRET_NEW)])
    csrf_old = await app_old.get('crypto.csrf').generate('form:login')
    assert await app_new.get('crypto.csrf').validate(csrf_old, 'form:login') is False
    ephemeral_old = await app_old.get('crypto.ephemeral').issue({'x': 1}, ttl=60)
    with pytest.raises(CryptoError):
        await app_new.get('crypto.ephemeral').validate(ephemeral_old)


async def test_vault_keyring_reseal_on_access():
    old = VaultService(SECRET_OLD, SECRET_NEW)
    record = await old.seal('psp:order_1', b'token-psp', aad=b'order:1')
    new = VaultService(SECRET_NEW, SECRET_OLD, previous_keks=[SECRET_NEW], previous_blind_keys=[SECRET_OLD])
    assert new.needs_rekey(record) is True
    assert await new.open('psp:order_1', record, aad=b'order:1') == b'token-psp'
    record = await new.seal('psp:order_1', b'token-psp', aad=b'order:1')
    assert new.needs_rekey(record) is False
    assert await new.open('psp:order_1', record, aad=b'order:1') == b'token-psp'
    stranger = VaultService(secrets.token_bytes(32), secrets.token_bytes(32))
    with pytest.raises(CryptoError, match='keyring'):
        await stranger.open('psp:order_1', record)


async def test_transaction_keyring_grace():
    old = TransactionSigner(SECRET_OLD)
    new = TransactionSigner(SECRET_NEW, previous_keys=[SECRET_OLD])
    payload = {'amount': 1990, 'currency': 'BRL', 'idempotency_key': 'order_1'}
    signature = await old.sign(payload)
    assert await new.verify(payload, signature) is True
    assert await TransactionSigner(SECRET_NEW).verify(payload, signature) is False
