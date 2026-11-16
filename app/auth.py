import hmac

from fastapi import HTTPException, Request

from app.config import get_settings


def is_authorized(headers) -> bool:
    """Com auth desligada, sempre True. Usado pelo middleware (antes de ler o corpo) e pela dependência."""
    settings = get_settings()
    if not settings.auth_enabled:
        return True
    header = headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() == "bearer" and token:
        # compara contra todos, sem curto-circuito, em tempo constante por token
        matches = [hmac.compare_digest(token.encode(), t.encode()) for t in settings.auth_tokens]
        return any(matches)
    return False


def require_auth(request: Request) -> None:
    """Dependência FastAPI. Com auth desligada não faz nada."""
    if not is_authorized(request.headers):
        raise HTTPException(status_code=401, detail="Não autorizado")
