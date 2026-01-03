import secrets
from fastapi import Request, HTTPException

CSRF_COOKIE_NAME = "csrf_token"
CSRF_FORM_FIELD = "csrf_token"


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def validate_csrf(request: Request, form_token: str):
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)

    if not cookie_token or not form_token:
        raise HTTPException(
            status_code=403,
            detail="CSRF token missing",
        )

    if not secrets.compare_digest(cookie_token, form_token):
        raise HTTPException(
            status_code=403,
            detail="Invalid CSRF token",
        )