from __future__ import annotations


class CryptoError(ValueError):
    """Erro de domínio do logos-crypto.

    Levantado em configuração inválida na composição (secret fraco, chave não
    parseável, signing_key ausente para token assinado) e em operação
    criptográfica rejeitada (adulteração, expiração, AAD divergente, kid
    desconhecido). Nunca há fallback silencioso.
    """
