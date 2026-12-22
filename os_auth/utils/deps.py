from uuid import UUID

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from os_auth.core.database import get_db
from os_auth.core.token_security import decode_access_token
from os_auth.services.auth_services import auth_service

bearer = HTTPBearer()


def get_current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer),
    db=Depends(get_db),
):
    try:
        payload = decode_access_token(creds.credentials)
    except jwt.ExpiredSignatureError as error:
        raise HTTPException(401, "Token expired") from error
    except jwt.PyJWTError as error:
        raise HTTPException(401, "Invalid token") from error
    try:
        user_id = UUID(payload["sub"])
    except (KeyError, ValueError) as error:
        raise HTTPException(401, "Invalid token") from error
    identity = auth_service.get_identity(db, user_id)
    if not identity or not identity.is_active:
        raise HTTPException(401, "Invalid token")
    if not auth_service.is_session_active(db, payload):
        raise HTTPException(401, "Session ended")
    return {"user_id": user_id}
