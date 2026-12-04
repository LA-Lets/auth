from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from os_auth.core.config import AUTH_DATABASE_URL, DB_POOL_RECYCLE_SECONDS

engine = create_engine(
    AUTH_DATABASE_URL,
    pool_pre_ping=True,
    pool_recycle=DB_POOL_RECYCLE_SECONDS,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
