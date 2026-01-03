from pydantic import BaseModel, EmailStr, field_validator

MAX_PASSWORD_BYTES = 64
MIN_PASSWORD_LENGTH = 3


class RegisterUserSchema(BaseModel):
    username: str
    email: EmailStr
    password: str

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str):
        if len(v) < 3:
            raise ValueError("Username must be at least 3 characters long")
        return v

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str):
        if len(v) < MIN_PASSWORD_LENGTH:
            raise ValueError("Password must be at least 3 characters long")

        if len(v.encode("utf-8")) > MAX_PASSWORD_BYTES:
            raise ValueError("Password must be at most 64 bytes")

        return v


class LoginUserSchema(BaseModel):
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str):
        if not v or len(v.strip()) == 0:
            raise ValueError("Username is required")
        return v

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str):
        if not v:
            raise ValueError("Password is required")
        return v