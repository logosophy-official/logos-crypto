from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Awaitable, Mapping, Optional


class AbstractTokenFactory(ABC):
    """Contrato da fábrica de tokens: emite e valida por tipo (opaque/signed/encrypted)."""

    @abstractmethod
    def issue(self, token_type: str, payload: Mapping[str, Any], ttl: Optional[int] = None) -> Awaitable[str]:
        ...

    @abstractmethod
    def validate(self, token_type: str, token: str) -> Awaitable[Mapping[str, Any]]:
        ...


class AbstractEphemeralTokenService(ABC):
    """Contrato de tokens efêmeros stateless (AES-256-GCM) com TTL embutido no envelope."""

    @abstractmethod
    def issue(self, payload: Mapping[str, Any], ttl: Optional[int] = None, aad: bytes = b'') -> Awaitable[str]:
        ...

    @abstractmethod
    def validate(self, token: str, aad: bytes = b'') -> Awaitable[Mapping[str, Any]]:
        ...


class AbstractTransactionSigner(ABC):
    """Contrato de assinatura HMAC-SHA256 de payloads com serialização canônica."""

    @abstractmethod
    def sign(self, payload: Mapping[str, Any]) -> Awaitable[str]:
        ...

    @abstractmethod
    def verify(self, payload: Mapping[str, Any], signature: str) -> Awaitable[bool]:
        ...


class AbstractCsrfService(ABC):
    """Contrato de token CSRF stateless (signed double-submit) com janela temporal."""

    @abstractmethod
    def generate(self, scope: str, session_id: Optional[str] = None) -> Awaitable[str]:
        ...

    @abstractmethod
    def validate(self, token: str, scope: str, session_id: Optional[str] = None) -> Awaitable[bool]:
        ...


class AbstractPasswordHasher(ABC):
    """Contrato de hash de senhas: salt aleatório, verify em tempo constante, needs_rehash."""

    @abstractmethod
    def hash(self, password: str) -> Awaitable[str]:
        ...

    @abstractmethod
    def verify(self, password: str, hashed: str) -> Awaitable[bool]:
        ...

    @abstractmethod
    def needs_rehash(self, hashed: str) -> bool:
        ...


class AbstractVault(ABC):
    """Contrato do vault: envelope encryption com DEK por credencial embrulhada pela KEK."""

    @abstractmethod
    def seal(self, credential_id: str, plaintext: bytes, aad: bytes = b'') -> Awaitable[dict]:
        ...

    @abstractmethod
    def open(self, credential_id: str, record: Mapping[str, Any], aad: bytes = b'') -> Awaitable[bytes]:
        ...

    @abstractmethod
    def blind_index(self, credential_id: str) -> str:
        ...


class AbstractGrantService(ABC):
    """Contrato de grants efêmeros escopados com binding ao contexto (AAD = fingerprint)."""

    @abstractmethod
    def issue(self, payload: Mapping[str, Any], context_fingerprint: str, ttl: Optional[int] = None) -> Awaitable[str]:
        ...

    @abstractmethod
    def validate(self, grant: str, context_fingerprint: str) -> Awaitable[Mapping[str, Any]]:
        ...
