import json
from fastapi import Request, Response

FLASH_COOKIE_NAME = "flash"


def set_flash(response: Response, message: str, category: str = "success"):
    payload = json.dumps(
        {
            "message": message,
            "category": category,
        }
    )

    response.set_cookie(
        FLASH_COOKIE_NAME,
        payload,
        httponly=True,
        samesite="lax",
    )


def pop_flash(request: Request, response: Response):
    raw = request.cookies.get(FLASH_COOKIE_NAME)
    if not raw:
        return None

    response.delete_cookie(FLASH_COOKIE_NAME)
    return json.loads(raw)
