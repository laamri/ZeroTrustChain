"""Routes HTTP des demandes d'adhésion et de leur admission (contrat admin.openapi.yaml v1)."""
from fastapi import FastAPI, Request
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse
from ztc_auth import ProblemError

BASE = "/api/v1/admin/membership-requests"
ORG_STATUS = "/api/v1/admin/organizations/{org_id}/status"
MAX_BODY = 16384


def client_of(request: Request) -> str:
    # Pas de confiance dans X-Forwarded-For : le service tourne avec --no-proxy-headers.
    return request.client.host if request.client else "inconnu"


async def json_body(request: Request) -> bytes:
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise ProblemError("VALIDATION_FAILED", "Corps application/json attendu.")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BODY:
            raise ProblemError("PAYLOAD_TOO_LARGE")
    return bytes(body)


def register(app: FastAPI, service, org_status=None) -> None:
    if org_status is not None:
        @app.patch(ORG_STATUS)
        async def set_org_status(org_id: str, request: Request):
            # Rôle coordinateur vérifié avant toute lecture du corps (US-035).
            await run_in_threadpool(service.authorize, "setOrgStatus", dict(request.headers))
            body = await json_body(request)
            result = await run_in_threadpool(org_status.set_status, dict(request.headers), org_id,
                                             request.headers.get("idempotency-key"), body)
            return JSONResponse(result, status_code=202, headers={"Cache-Control": "no-store"})

    @app.post(BASE)
    async def request_membership(request: Request):
        body = await json_body(request)
        created = await run_in_threadpool(service.submit, client_of(request), body)
        return JSONResponse(created, status_code=201,
                            headers={"Location": f"{BASE}/{created['request_id']}/status"})

    @app.get(BASE)
    async def list_membership_requests(request: Request, status: str = "pending"):
        return await run_in_threadpool(service.list, dict(request.headers), status)

    @app.get(BASE + "/{request_id}")
    async def get_membership_request(request_id: str, request: Request):
        return await run_in_threadpool(service.get, dict(request.headers), request_id)

    @app.patch(BASE + "/{request_id}")
    async def decide_membership(request_id: str, request: Request):
        # Rôle vérifié avant toute lecture du corps.
        await run_in_threadpool(service.authorize, "decideMembership", dict(request.headers))
        body = await json_body(request)
        result = await run_in_threadpool(service.decide, dict(request.headers), request_id,
                                         request.headers.get("idempotency-key"), body)
        return JSONResponse(result, status_code=202)

    @app.get(BASE + "/{request_id}/status")
    async def get_membership_request_status(request_id: str, request: Request):
        return await run_in_threadpool(service.status, client_of(request), request_id,
                                       request.headers.get("authorization"))

    @app.post(BASE + "/{request_id}/account-challenge")
    async def request_account_challenge(request_id: str, request: Request):
        result = await run_in_threadpool(service.challenge, client_of(request), request_id,
                                         request.headers.get("authorization"))
        return JSONResponse(result, status_code=201)

    @app.post(BASE + "/{request_id}/account-proof")
    async def submit_account_proof(request_id: str, request: Request):
        body = await json_body(request)
        return await run_in_threadpool(service.prove, client_of(request), request_id,
                                       request.headers.get("authorization"), body)
