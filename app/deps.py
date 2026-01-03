from app.database import SessionLocal
from fastapi import Request, HTTPException, Depends
from jose import JWTError
from app.jwt_utils import decode_token
from app.models import User
from sqlalchemy.orm import Session
import logging

logger = logging.getLogger(__name__)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
):
    token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(status_code=401)

    try:
        payload = decode_token(token)
    except JWTError:
        raise HTTPException(status_code=401)

    if payload.get("type") != "access":
        raise HTTPException(status_code=401)

    user = db.query(User).get(int(payload["sub"]))
    if not user:
        raise HTTPException(status_code=401)

    return user

def get_current_user_or_redirect(
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        return get_current_user(request, db)
    except HTTPException:
        return None