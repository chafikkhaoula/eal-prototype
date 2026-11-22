from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from app.core.auth import get_allowed_roles_for_path, is_open_path, verify_access_token
from app.core.config import settings
from app.routers.health import router as health_router
from app.routers.publish import router as publish_router
from app.routers.publish_async import router as publish_async_router
from app.routers.documents import router as documents_router
from app.routers.consent import router as consent_router
from app.routers.audit import router as audit_router
from app.routers.access import router as access_router
from app.routers.verify import router as verify_router
from app.routers.benchmark import router as benchmark_router
from app.routers.auth import router as auth_router
from app.routers.demo_patients import router as demo_patients_router
from app.services.demo_patients import is_demo_patient, scoped_patients

app = FastAPI(title="EAL Gateway", version="0.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def authz_middleware(request: Request, call_next):
    path = request.url.path

    # Important: never block CORS preflight requests
    if request.method == "OPTIONS":
        return await call_next(request)

    if is_open_path(path):
        return await call_next(request)

    allowed_roles = get_allowed_roles_for_path(path)
    if not allowed_roles:
        return JSONResponse(status_code=403, content={"detail": "Endpoint has no configured access policy"})

    authorization = request.headers.get("authorization", "")
    if not authorization.startswith("Bearer "):
        return JSONResponse(status_code=401, content={"detail": "Authentication required"})

    token = authorization.removeprefix("Bearer ").strip()
    payload = verify_access_token(token)
    if not payload:
        return JSONResponse(status_code=401, content={"detail": "Invalid or expired token"})

    user_role = payload.get("role", "")
    if user_role not in allowed_roles:
        return JSONResponse(
            status_code=403,
            content={"detail": f"Role '{user_role}' is not allowed to access this endpoint"},
        )

    if settings.EAL_CONTROLLED_CONTENT_ENABLED and path.startswith(("/view-cid/", "/verify-cid/")):
        return JSONResponse(status_code=404, content={"detail": "Use a publication or access receipt"})

    if any(is_demo_patient(p) for p in payload.get("patients", [])):
        payload["patients"] = await run_in_threadpool(scoped_patients, payload["patients"])
    request.state.user = payload
    return await call_next(request)


app.include_router(health_router)
app.include_router(auth_router)
app.include_router(demo_patients_router)
app.include_router(publish_router)
app.include_router(publish_async_router)
app.include_router(documents_router)
app.include_router(consent_router)
app.include_router(audit_router)
app.include_router(access_router)
app.include_router(verify_router)
app.include_router(benchmark_router)


@app.get("/")
async def root():
    return {"name": "EAL Gateway", "status": "running"}
