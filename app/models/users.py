from uuid import uuid4

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Uuid, func

from app.core.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)

    user_id = Column(Uuid(as_uuid=True), default=uuid4, unique=True, nullable=False, index=True)

    username = Column(String(100), unique=True, nullable=False)
    email = Column(String(320), unique=True, nullable=False, index=True)
    hashed_password = Column(String, nullable=False)

    is_active = Column(Boolean, nullable=False, default=True)
    is_verified = Column(Boolean, nullable=False, default=False)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())