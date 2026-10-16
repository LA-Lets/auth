from app.services.auth_services import auth_service
from app.schema.auth_shcema import LoginRequest, TokenOut
from app.utils.cookies import set_refresh_cookie, clear_refresh_cookie
from app.core.database import get_db
from fastapi import APIRouter, Depends, Response, Cookie, HTTPException

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/login", response_model=TokenOut)
def login_route(body: LoginRequest, response: Response, db=Depends(get_db)):
    access, refresh = auth_service.login(db, body.email, body.password)
    set_refresh_cookie(response, refresh)
    return {"access_token": access, "token_type": "bearer"}

@router.post("/refresh", response_model=TokenOut)
def refresh_route(response: Response, db=Depends(get_db),
                  refresh_token: str | None = Cookie(default=None)):
    if not refresh_token:
        raise HTTPException(401)
    access, new_refresh = auth_service.refresh(db, refresh_token)
    set_refresh_cookie(response, new_refresh)
    return {"access_token": access, "token_type": "bearer"}

@router.post("/logout", status_code=204)
def logout_route(response: Response, db=Depends(get_db),
                 refresh_token: str | None = Cookie(default=None)):
    if refresh_token:
        auth_service.logout(db, refresh_token)
    clear_refresh_cookie(response)