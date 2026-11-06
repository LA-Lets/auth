from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field



class PasswordMixin(BaseModel):
    password: str = Field(min_length=8, max_length=128)

class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128) 

class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 15 * 60

class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)

class RegisterIn(PasswordMixin):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=100)

class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: UUID
    username: str
    email: EmailStr


class LoginOut(TokenOut):
    user: UserOut