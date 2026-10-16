from app.core.token_security import COOKIE_SECURE, CROSS_SITE, REFRESH_TOKEN_EXPIRE_DAYS

COOKIE_NAME = "refresh_token"

def set_refresh_cookie(response, raw_token: str):
    response.set_cookie(
        COOKIE_NAME, raw_token,
        max_age=REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="none" if CROSS_SITE else "lax",
        path="/auth",         
    )

def clear_refresh_cookie(response):
    response.delete_cookie(COOKIE_NAME, path="/auth")