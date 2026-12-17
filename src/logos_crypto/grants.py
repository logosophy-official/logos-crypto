from __future__ import annotations

from typing import Any, Mapping, Optional, Sequence

from logos_crypto.abstract import AbstractGrantService
from logos_crypto.ephemeral import EphemeralTokenService
from logos_crypto.errors import CryptoError
from logos_crypto.util import canonical_json


class GrantService(AbstractGrantService):
    """Grant efêmero escopado (capability): token opaco cifrado AES-256-GCM com
    binding ao contexto de quem usa via AAD (context_fingerprint) e escopo por
    pedido no payload (ex.: {'scope': {'order_key': 'order_1'}}).

    Um admin emite o grant para um worker; cada pedido do worker usa o grant com
    seu próprio fingerprint — o AAD divergente rejeita o uso fora do contexto
    autorizado. Revogação imediata (denylist de jti) é extensão store-backed do
    logos-security, fora do escopo stateless deste serviço.
    """

    def __init__(self, key: bytes, default_ttl: int = 300, previous_keys: Sequence[bytes] = ()) -> None:
        self._inner = EphemeralTokenService(key, default_ttl, previous_keys)

    async def issue(self, payload: Mapping[str, Any], context_fingerprint: str, ttl: Optional[int] = None) -> str:
        if not context_fingerprint:
            raise CryptoError('context_fingerprint não pode ser vazio: grant exige binding ao contexto')
        return await self._inner.issue(payload, ttl=ttl, aad=context_fingerprint.encode('utf-8'))

    async def validate(self, grant: str, context_fingerprint: str) -> Mapping[str, Any]:
        if not context_fingerprint:
            raise CryptoError('context_fingerprint não pode ser vazio: grant exige binding ao contexto')
        return await self._inner.validate(grant, aad=context_fingerprint.encode('utf-8'))

    async def attenuate(self, payload: Mapping[str, Any], scopes: list[str]) -> Mapping[str, Any]:
        """Sub-grant com escopo atenuado (modelo caveats/Macaroon): o novo payload
        carrega só os escopos herdados do grant pai. Nunca expande — o grant pai
        deve declarar `scopes: list[str]` e qualquer escopo pedido fora dele
        levanta CryptoError."""
        parent_scopes = payload.get('scopes')
        if not isinstance(parent_scopes, list) or not all(isinstance(s, str) for s in parent_scopes):
            raise CryptoError('grant pai deve declarar "scopes" como list[str] para ser atenuado')
        if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
            raise CryptoError('scopes deve ser list[str]')
        if not scopes:
            raise CryptoError('scopes não pode ser vazio: grant sem escopo não faz sentido')
        ausentes = [s for s in scopes if s not in parent_scopes]
        if ausentes:
            raise CryptoError(f'attenuate não pode conceder escopos ausentes no grant pai: {ausentes}')
        result = {'scopes': list(scopes), 'parent': dict(payload)}
        try:
            canonical_json(result)
        except Exception as exc:
            raise CryptoError(f'payload do grant não serializável em JSON canônico: {exc}') from exc
        return result
