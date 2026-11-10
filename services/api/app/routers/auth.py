from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from app.core.auth import authenticate_user, create_access_token

router = APIRouter()
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)

def public(user):
    return {k:v for k,v in user.items() if k not in {"authVersion","sub","exp"}}

@router.post("/auth/login")
async def login(payload: LoginRequest):
    try:
        user = authenticate_user(payload.username, payload.password)
    except (OSError, RuntimeError, KeyError, ValueError) as error:
        raise HTTPException(status_code=503, detail="Identity configuration unavailable") from error
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {"status":"ok", "token":create_access_token(user), "user":public(user)}

@router.get("/auth/me")
async def me(request: Request):
    return {"status":"ok", "user":public(request.state.user)}
