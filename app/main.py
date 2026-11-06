from fastapi import FastAPI

from app.core.config import AUTO_CREATE_TABLES
from app.core.database import Base, engine
from app.routes.auth_router import router as auth_router
from app.routes.otp_routes import router as otp_router


app = FastAPI(title="Auth API")


@app.on_event("startup")
def create_tables() -> None:
	if AUTO_CREATE_TABLES:
		Base.metadata.create_all(bind=engine)


app.include_router(auth_router)
app.include_router(otp_router)
