import os
from fastapi import FastAPI, Request, Form, Depends, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from dotenv import load_dotenv
from jose import JWTError
from app.logging_config import setup_logging
import time
import logging

from app.database import SessionLocal
from app.models import User, RefreshToken
from app.auth import hash_password, verify_password
from app.deps import get_db, get_current_user, get_current_user_or_redirect
from app.schemas import RegisterUserSchema, LoginUserSchema
from app.csrf import generate_csrf_token, validate_csrf, CSRF_COOKIE_NAME, CSRF_FORM_FIELD
from app.flash import pop_flash, set_flash
from app.jwt_utils import create_access_token, create_refresh_token, decode_token

setup_logging()
load_dotenv()

logger = logging.getLogger("app.request")

app = FastAPI()
templates = Jinja2Templates(directory="app/templates")

def format_errors(detail: list) -> dict:
    errors = {}
    for err in detail:
        field = err["loc"][-1]
        errors.setdefault(field, []).append(err["msg"])
    return errors

@app.middleware("http")
async def request_logging_middleware(request: Request, call_next):
    start_time = time.time()

    response = None
    try:
        response = await call_next(request)
        return response
    finally:
        process_time = round((time.time() - start_time) * 1000, 2)

        logger.info(
            "http_request",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code if response else 500,
                "duration_ms": process_time,
                "client_ip": request.client.host if request.client else None,
            },
        )

@app.middleware("http")
async def flash_middleware(request: Request, call_next):
    
    request.state.flash = None

    response = await call_next(request)

    flash = pop_flash(request, response)
    if flash:
        request.state.flash = flash

    return response

# Register Routes
@app.get("/register")
def register_form(request: Request):
    csrf_token = generate_csrf_token()

    response = templates.TemplateResponse(
        "register.html",
        {
            "request": request,
            "form_data": {},
            "csrf_token": csrf_token,
            "flash": getattr(request.state, "flash", None),
        },
    )

    response.set_cookie(
        CSRF_COOKIE_NAME,
        csrf_token,
        httponly=True,
        samesite="lax",
    )

    return response

@app.post("/register")
async def register_user(
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        form = await request.form()

        validate_csrf(
            request,
            form.get("csrf_token"),
        )

        data = RegisterUserSchema(
            username=form.get("username"),
            email=form.get("email"),
            password=form.get("password"),
        )

        existing_user = (
            db.query(User)
            .filter(
                (User.username == data.username)
                | (User.email == data.email)
            )
            .first()
        )

        if existing_user:
            raise HTTPException(
                status_code=422,
                detail=[
                    {
                        "loc": ["body", "username"],
                        "msg": "Username or email already exists",
                        "type": "value_error",
                    }
                ],
            )

        user = User(
            username=data.username,
            email=data.email,
            password_hash=hash_password(data.password),
        )

        db.add(user)
        db.commit()

        response = RedirectResponse("/login", status_code=302)
        set_flash(
            response,
            "Registration successful. Please log in.",
            category="success",
        )
        return response

    except HTTPException as e:
        if e.status_code in (422, 403):
            return templates.TemplateResponse(
                "register.html",
                {
                    "request": request,
                    "errors": {"csrf": [e.detail]},
                    "form_data": {
                        "username": form.get("username"),
                        "email": form.get("email"),
                    },
                    "csrf_token": generate_csrf_token(),
                    "flash": getattr(request.state, "flash", None),
                },
                status_code=e.status_code,
            )
        raise

# Login Routes
@app.get("/login")
def login_form(request: Request):
    csrf_token = generate_csrf_token()

    response = templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "form_data": {},
            "csrf_token": csrf_token,
            "flash": getattr(request.state, "flash", None),
        },
    )

    response.set_cookie(
        CSRF_COOKIE_NAME,
        csrf_token,
        httponly=True,
        samesite="lax",
    )

    return response

@app.post("/login")
async def login_user(
    request: Request,
    db: Session = Depends(get_db),
):
    form = await request.form()
    validate_csrf(request, form.get("csrf_token"))

    data = LoginUserSchema(
        username=form.get("username"),
        password=form.get("password"),
    )

    user = db.query(User).filter(User.username == data.username).first()
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    access_token = create_access_token(user.id)
    refresh_token, expires_at = create_refresh_token(user.id)

    db_token = RefreshToken(
        token=refresh_token,
        user_id=user.id,
        expires_at=expires_at,
    )
    db.add(db_token)
    db.commit()

    response = RedirectResponse("/", status_code=302)
    response.set_cookie(
        "access_token",
        access_token,
        httponly=True,
        samesite="lax",
    )
    response.set_cookie(
        "refresh_token",
        refresh_token,
        httponly=True,
        samesite="lax",
    )
    
    return response

# Home Route
@app.get("/", response_model=None)
def home(
    request: Request,
    user: User | None = Depends(get_current_user_or_redirect),
):
    if user is None:
        return RedirectResponse("/login", status_code=302)

    return templates.TemplateResponse(
        "home.html",
        {
            "request": request,
            "flash": getattr(request.state, "flash", None),
        },
    )

# Logout Route
@app.get("/logout")
def logout(
    request: Request,
    db: Session = Depends(get_db),
):
    refresh_token = request.cookies.get("refresh_token")
    if refresh_token:
        db.query(RefreshToken).filter(
            RefreshToken.token == refresh_token
        ).delete()
        db.commit()

    response = RedirectResponse("/login", status_code=302)
    response.delete_cookie("access_token")
    response.delete_cookie("refresh_token")
    return response


# Refresh Token Route
@app.post("/token/refresh")
def refresh_access_token(
    request: Request,
    db: Session = Depends(get_db),
):
    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise HTTPException(status_code=401)

    try:
        payload = decode_token(refresh_token)
    except JWTError:
        raise HTTPException(status_code=401)

    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401)

    db_token = (
        db.query(RefreshToken)
        .filter(RefreshToken.token == refresh_token)
        .first()
    )

    if not db_token:
        raise HTTPException(status_code=401)

    access_token = create_access_token(int(payload["sub"]))

    response = RedirectResponse("/", status_code=302)
    response.set_cookie(
        "access_token",
        access_token,
        httponly=True,
        samesite="lax",
    )
    return response