FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /workspace
COPY --from=admin requirements*.txt services/admin/
COPY --from=gateway requirements*.txt services/gateway/
COPY --from=sharing requirements*.txt services/sharing/
COPY --from=ztc_auth requirements.txt libs/ztc_auth/
COPY --from=ztc_chain requirements.txt libs/ztc_chain/
RUN pip install --no-cache-dir -r services/admin/requirements-dev.txt -r services/gateway/requirements-dev.txt -r services/sharing/requirements-dev.txt -r libs/ztc_auth/requirements.txt -r libs/ztc_chain/requirements.txt
COPY --from=admin app services/admin/app
COPY --from=admin tests services/admin/tests
COPY --from=gateway app services/gateway/app
COPY --from=sharing app services/sharing/app
COPY --from=blockchain app services/blockchain/app
COPY --from=ztc_auth ztc_auth libs/ztc_auth/ztc_auth
COPY --from=ztc_chain ztc_chain libs/ztc_chain/ztc_chain
COPY --from=crypto ctishare_crypto.py tools/contracts/ctishare_crypto.py
COPY --from=contracts . Docs/contracts
COPY . tests/directory_integration
ENV PYTHONPATH=/workspace/services/admin:/workspace/services/admin/tests:/workspace/libs/ztc_auth:/workspace/libs/ztc_chain:/workspace/tools/contracts \
    ZTC_ROLE_MATRIX_FILE=/workspace/Docs/contracts/v1/role-matrix.v1.json \
    ZTC_CONTRACT_SCHEMAS_DIR=/workspace/Docs/contracts/v1/schemas
RUN useradd --uid 10001 --no-create-home app
USER app
CMD ["python", "-B", "-m", "unittest", "discover", "-s", "tests/directory_integration", "-v"]
