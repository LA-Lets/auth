from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, EmailStr, Field, ConfigDict, field_validator



class RegisterRequest(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = "user" 

class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128) 

class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 15 * 60

# class LoginOut(TokenOut):
#     user: UserOut



# # ---------- shared ----------
# class PasswordMixin(BaseModel):
#     password: str = Field(min_length=8, max_length=128)

#     @field_validator("password")
#     @classmethod
#     def strong_password(cls, v: str) -> str:
#         if not any(c.isupper() for c in v) or not any(c.islower() for c in v) \
#            or not any(c.isdigit() for c in v):
#             raise ValueError("Password needs upper, lower case and a digit")
#         return v


# # ---------- register ----------
# class RegisterIn(PasswordMixin):
#     email: EmailStr
#     full_name: str = Field(min_length=1, max_length=100)
#     # role is NOT accepted from the client; assign it server-side
#     # (default role, or via an admin-only endpoint)


# class UserOut(BaseModel):
#     model_config = ConfigDict(from_attributes=True)

#     id: UUID
#     email: EmailStr
#     full_name: str
#     role: str
#     is_verified: bool
#     created_at: datetime


# # ---------- login / tokens ----------






class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: EmailStr
    role: str


class LoginOut(TokenOut):
    user: UserOut


# # ---------- email verification ----------
# class VerifyEmailIn(BaseModel):
#     token: str


# class ResendVerificationIn(BaseModel):
#     email: EmailStr


# # ---------- password reset ----------
# class ForgotPasswordIn(BaseModel):
#     email: EmailStr


# class ResetPasswordIn(PasswordMixin):
#     token: str


# class ChangePasswordIn(BaseModel):     # logged-in user
#     current_password: str
#     new_password: str = Field(min_length=8, max_length=128)


# # ---------- generic ----------
# class MessageOut(BaseModel):
#     message: str