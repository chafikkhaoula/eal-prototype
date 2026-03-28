from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

from app.core.auth import authenticate_user, create_access_token, verify_access_token

router = APIRouter()


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/auth/login")
async def login(payload: LoginRequest):
    user = authenticate_user(payload.username, payload.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = create_access_token(user)

    return {
        "status": "ok",
        "token": token,
        "user": user,
    }


@router.get("/auth/me")
async def me(authorization: str = Header(default="")):
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")

    token = authorization.removeprefix("Bearer ").strip()
    payload = verify_access_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    return {
        "status": "ok",
        "user": {
            "username": payload["sub"],
            "role": payload["role"],
            "allowedPages": payload["allowedPages"],
        },
    }
