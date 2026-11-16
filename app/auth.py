import hmac

from fastapi import HTTPException, Request

from app.config import get_settings


def require_auth(request: Request) -> None:
    """Dependência FastAPI. Com auth desligada não faz nada."""
    settings = get_settings()
    if not settings.auth_enabled:
        return
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() == "bearer" and token:
        # compara contra todos, sem curto-circuito, em tempo constante por token
        matches = [hmac.compare_digest(token.encode(), t.encode()) for t in settings.auth_tokens]
        if any(matches):
            return
    raise HTTPException(status_code=401, detail="Não autorizado")
