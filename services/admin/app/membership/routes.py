"""Routes HTTP des demandes d'adhésion (contrat admin.openapi.yaml v1)."""
from fastapi import FastAPI, Request
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse
from ztc_auth import ProblemError

BASE = "/api/v1/admin/membership-requests"
MAX_BODY = 16384


def client_of(request: Request) -> str:
    # Pas de confiance dans X-Forwarded-For : le service tourne avec --no-proxy-headers.
    return request.client.host if request.client else "inconnu"


def register(app: FastAPI, service) -> None:
    @app.post(BASE)
    async def request_membership(request: Request):
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise ProblemError("VALIDATION_FAILED", "Corps application/json attendu.")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_BODY:
                raise ProblemError("PAYLOAD_TOO_LARGE")
        created = await run_in_threadpool(service.submit, client_of(request), bytes(body))
        return JSONResponse(created, status_code=201,
                            headers={"Location": f"{BASE}/{created['request_id']}/status"})

    @app.get(BASE)
    async def list_membership_requests(request: Request, status: str = "pending"):
        return await run_in_threadpool(service.list, dict(request.headers), status)

    @app.get(BASE + "/{request_id}")
    async def get_membership_request(request_id: str, request: Request):
        return await run_in_threadpool(service.get, dict(request.headers), request_id)

    @app.get(BASE + "/{request_id}/status")
    async def get_membership_request_status(request_id: str, request: Request):
        return await run_in_threadpool(service.status, client_of(request), request_id,
                                       request.headers.get("authorization"))
