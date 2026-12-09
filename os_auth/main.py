import os
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from os_auth.core.config import AUTO_CREATE_TABLES
from os_auth.core.database import Base, engine
from os_auth.routes.auth_router import (
    router as auth_router,
)
from os_auth.routes.auth_router import (
    session_router,
)
from os_auth.routes.otp_routes import router as otp_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    if AUTO_CREATE_TABLES:
        Base.metadata.create_all(bind=engine)

    yield


app = FastAPI(
    title="Auth API",
    lifespan=lifespan,
)


allowed_origins = [
    origin.strip() for origin in os.getenv("ALLOWED_ORIGINS", "").split(",") if origin.strip()
]

if not allowed_origins and os.getenv("APP_ENV") != "production":
    allowed_origins = ["http://localhost:3000","http://localhost:5173"]


app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Request-ID",
    ],
    expose_headers=["X-Request-ID"],
)


@app.middleware("http")
async def attach_request_id(request: Request, call_next):
    request_id = request.headers.get("x-request-id", str(uuid.uuid4()))

    request.state.request_id = request_id

    response = await call_next(request)
    response.headers["x-request-id"] = request_id

    return response


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError):
    errors = exc.errors()
    for err in errors:
        if err.get("type") == "json_invalid":
            reason = err.get("ctx", {}).get("error", "malformed JSON")
            return JSONResponse(
                status_code=422,
                content={
                    "detail": f"Invalid JSON in request body ({reason}). Escape backslashes as \\\\ and quotes as \\\".",
                    "errors": errors,
                },
            )
    return JSONResponse(status_code=422, content={"detail": errors})


app.include_router(auth_router)
app.include_router(session_router)
app.include_router(otp_router)
