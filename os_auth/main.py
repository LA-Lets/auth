from fastapi import FastAPI

from os_auth.core.config import AUTO_CREATE_TABLES
from os_auth.core.database import Base, engine
from os_auth.routes.auth_router import router as auth_router, session_router
from os_auth.routes.otp_routes import router as otp_router


app = FastAPI(title="Auth API")


@app.on_event("startup")
def create_tables() -> None:
    if AUTO_CREATE_TABLES:
        Base.metadata.create_all(bind=engine)


app.include_router(auth_router)
app.include_router(session_router)
app.include_router(otp_router)
