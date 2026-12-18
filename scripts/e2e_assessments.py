"""US-044: real AssessmentRegistry and blockchain HTTP service on a disposable Hardhat node.

Creates its own loopback RPC, random funded test accounts and private temporary data.
Reception transport and directory are explicit fixtures; no MISP, Besu or operator secret.
Requires Node 24+, npm --prefix contracts ci, compiled contracts, Sharing/auth/ztc_chain deps.
"""
from contextlib import ExitStack
import argparse
import hashlib
import gc
import json
import os
import secrets  # Load stdlib before adding tools/, which also contains the US-005 secrets package.
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ('tools', 'tools/contracts', 'libs/ztc_auth', 'libs/ztc_chain', 'services/sharing')]
import recovery
import httpx
from eth_account import Account
from web3 import Web3
from fastapi.testclient import TestClient
from ztc_auth.testing import FakeGateway
from ztc_auth.exchange import sign_headers


def free_port():
    with socket.socket() as stream:
        stream.bind(('127.0.0.1', 0))
        return stream.getsockname()[1]


def await_ready(process, probe, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError('Owned test process exited')
        try:
            if probe(): return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError('Owned test service did not become ready')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, default=ROOT / 'reports/us044-assessments.json')
    parser.add_argument('--partner-view', action='store_true', help='Also exercise US-045 consultation on the real registry')
    parser.add_argument('--diagnostics', type=Path, help='Private NEW file outside repository; never publish')
    args = parser.parse_args()
    if args.diagnostics and (args.diagnostics.resolve() == ROOT or ROOT in args.diagnostics.resolve().parents):
        parser.error('Diagnostics must stay outside the repository')
    report = dict(story='US-044', revision=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT).decode().strip(),
        passed=False, checks=[], topology=dict(registry='Real Solidity on isolated Hardhat, chain_id=20261; no QBFT',
            blockchain='Real subprocess, loopback HTTP, authenticated sharing caller',
            sharing='Real ASGI API, CTI1/RSA crypto and persistent stores',
            directory='Verified-key and signing-key fixtures', reception='Signed mock transport; no MISP or producer HTTP process'))
    if args.partner_view:
        report['story'] = 'US-045'
        report['topology']['consultation'] = 'Producer Sharing with its own blockchain HTTP service; signed mock assessor transport; deliberately lagging index and real pending transaction'
        if args.report == ROOT / 'reports/us044-assessments.json': args.report = ROOT / 'reports/us045-assessment-view.json'
    report['source_sha256'] = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in (
        'services/sharing/app/assessments.py', 'services/sharing/app/packets.py', 'services/sharing/app/main.py',
        'libs/ztc_auth/ztc_auth/middleware.py', 'libs/ztc_auth/ztc_auth/matrix.py', 'Docs/contracts/v1/role-matrix.v1.json',
        'scripts/e2e_assessments.py', 'contracts/src/AssessmentRegistry.sol')}
    if args.partner_view:
        for name in ('scripts/assessment_view_recipe.py', 'services/sharing/app/assessment_view.py',
                     'services/blockchain/app/ledger/reads.py'):
            report['source_sha256'][name] = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
    phase = 'initialization'
    with recovery.private_temp() as work, ExitStack() as stack:
        processes = []
        def launch(command, cwd, env=None, name='process'):
            log = stack.enter_context((work / (name + '.log')).open('wb'))
            process = subprocess.Popen(command, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            processes.append(process)
            return process
        def check(name, result):
            report['checks'].append(dict(scenario=name, passed=bool(result)))
            if not result: raise RuntimeError('Acceptance observation differs')
        try:
            phase = 'start owned Hardhat RPC'
            rpc = f'http://127.0.0.1:{free_port()}'
            node = launch([shutil.which('node'), str(ROOT / 'contracts/node_modules/hardhat/dist/src/cli.js'),
                '--network', 'registryTest', 'node', '--hostname', '127.0.0.1', '--port', rpc.rsplit(':', 1)[1]],
                ROOT / 'contracts', name='hardhat')
            w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={'timeout': 3}))
            await_ready(node, lambda: w3.eth.chain_id == 20261)
            accounts = {name: Account.create() for name in ('governance', 'recipient', 'producer', 'outsider')}
            for name, account in accounts.items():
                response = w3.provider.make_request('hardhat_setBalance', [account.address, hex(10**22)])
                if 'error' in response: raise RuntimeError('Cannot fund test account')
                key = work / (name + '.key'); key.write_text(account.key.hex(), encoding='ascii'); recovery.protect(key)
            phase = 'deploy actual core registries'
            manifest_file = work / 'core.json'
            result = subprocess.run([sys.executable, str(ROOT / 'tools/chain/deploy_core.py'), 'deploy',
                '--rpc', rpc, '--environment', 'us044-disposable', '--manifest', str(manifest_file), '--skip-compile',
                '--deployer-key-file', str(work / 'governance.key')], cwd=ROOT, capture_output=True)
            (work / 'deployment.log').write_bytes(result.stdout + result.stderr)
            if result.returncode:
                raise RuntimeError('Disposable core deployment failed')
            manifest = json.loads(manifest_file.read_text(encoding='utf-8'))
            contracts = {name: w3.eth.contract(address=entry['address'], abi=entry['abi'])
                         for name, entry in manifest['contracts'].items()}
            report['contracts'] = {name: dict(address=entry['address'], runtime_code_sha256=hashlib.sha256(
                bytes(w3.eth.get_code(entry['address']))).hexdigest()) for name, entry in manifest['contracts'].items()}
            def transact(function, who):
                account = accounts[who]
                tx = function.build_transaction(dict(chainId=20261, gas=3_000_000, gasPrice=0,
                    nonce=w3.eth.get_transaction_count(account.address, 'pending'), **{'from': account.address}))
                receipt = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction), timeout=15)
                if receipt.status != 1: raise RuntimeError('Setup transaction reverted')
                return receipt
            phase = 'prepare real signed reception'
            for key in tuple(os.environ):
                if key.startswith(('DIRECTORY_', 'REQUEST_SIGNING_', 'GOVERNANCE_')):
                    os.environ.pop(key, None)
            os.environ.pop('CHAIN_URL', None)
            os.environ.pop('CTI_URL', None)
            os.environ.update(ORG_SLUG='org-a', ORG_ID='0x' + 'a' * 64, DATA_DIR=str(work / 'sharing'),
                GATEWAY_PUBLIC_KEY_FILE=str(work / 'absent-gateway.pub'),
                SHARING_CALLER_PUBLIC_DIR=str(work / 'callers'), PUBLICATION_RECOVERY_INTERVAL='0',
                ZTC_ROLE_MATRIX_FILE=str(ROOT / 'Docs/contracts/v1/role-matrix.v1.json'),
                ZTC_CONTRACT_SCHEMAS_DIR=str(ROOT / 'Docs/contracts/v1/schemas'))
            # The fixture names A as recipient, B as producer; roles are explicit in the report.
            from tests.test_receptions import ORG_A, ORG_B, ORG_C, PUB, RSA, Producer, Directory, seal, verified
            os.environ['ORG_ID'] = ORG_A
            gateway = FakeGateway(work / 'gateway', 'org-a', ORG_A)
            os.environ['GATEWAY_PUBLIC_KEY_FILE'] = str(gateway.public_key_file)
            from app import main as sharing, envelopes, packets, assessments
            for org, name in ((ORG_A, 'recipient'), (ORG_B, 'producer'), (ORG_C, 'outsider')):
                transact(contracts['OrganizationRegistry'].functions.registerOrganization(org, accounts[name].address), 'governance')
            sealed, wrapped = seal()
            transact(contracts['PublicationRegistry'].functions.publishV1(PUB, sealed.ciphertext_sha256, [ORG_A]), 'producer')
            producer = Producer(work); producer.blob, producer.envelope = sealed.blob, wrapped[ORG_A]
            directory = Directory(); directory.verify = verified
            chain_url = f'http://127.0.0.1:{free_port()}'
            os.environ['CHAIN_URL'] = chain_url
            app = sharing.create_app(directory=directory, exchange_transport=httpx.MockTransport(producer),
                keyring=lambda: envelopes.KeyRing(ORG_A, {f'{ORG_A[2]}-enc-2026': RSA[ORG_A]}))
            client = stack.enter_context(TestClient(app, raise_server_exceptions=False))
            phase = 'start real blockchain service'
            environment = dict(os.environ, PYTHONPATH=os.pathsep.join(str(ROOT / p) for p in
                ('services/blockchain', 'libs/ztc_auth', 'libs/ztc_chain')), DATA_DIR=str(work / 'chain-data'),
                CHAIN_RPC_URL=rpc, CHAIN_ID='20261', CHAIN_MANIFEST_FILE=str(manifest_file),
                TX_KEY_FILE=str(work / 'recipient.key'), CALLER_PUBLIC_KEY_DIR=str(work / 'callers'), RECEIPT_POLL_SECONDS='0.2')
            chain = launch([sys.executable, '-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1',
                '--port', chain_url.rsplit(':', 1)[1], '--no-access-log'], ROOT / 'services/blockchain', environment, name='blockchain')
            with httpx.Client(trust_env=False, timeout=2) as health:
                await_ready(chain, lambda: health.get(chain_url + '/internal/chain/health').status_code == 200)
            headers = gateway.headers('contributor', 'sharing', user_id=str(uuid.uuid4()))
            reception = client.post(sharing.RECEPTIONS_PATH, headers=dict(headers, **{'Idempotency-Key': str(uuid.uuid4())}),
                json=dict(publication_id=PUB, version=1))
            check('real-crypto-reception-verified-against-live-registry', reception.status_code == 202 and reception.json().get('state') == 'verified')
            phase = 'submit assessment and follow actual receipt'
            operation = str(uuid.uuid4())
            body = dict(publication_id=PUB, version=1, verdict='doubtful', confidence=35,
                        justification='SYNTHETIC-US044-CANARY : observation indépendante encore indéterminée.')
            nonce = w3.eth.get_transaction_count(accounts['recipient'].address)
            submitted = client.post(assessments.BASE, json=body, headers=dict(headers, **{'Idempotency-Key': operation}))
            check('assessment-accepted-without-plaintext-in-task', submitted.status_code == 202 and 'justification' not in submitted.json())
            task = submitted.json()
            for _ in range(30):
                task = client.get(assessments.BASE + '/' + operation, headers=headers).json()
                if task.get('state') in ('confirmed', 'failed', 'reverted'): break
                time.sleep(0.2)
            check('real-confirmed-receipt', task.get('state') == 'confirmed' and task.get('tx', {}).get('block_number', 0) > 0)
            row = contracts['AssessmentRegistry'].functions.getAssessment(PUB, 1, ORG_A).call()
            check('contract-attributes-assessor-from-signer', Web3.to_hex(row[0]) == ORG_A and row[1] == accounts['recipient'].address)
            check('protected-packet-hash-is-actual-registry-hash', Web3.to_hex(row[4]) == task['justification_sha256'])
            replay = client.post(assessments.BASE, json=body, headers=dict(headers, **{'Idempotency-Key': operation}))
            check('same-key-replay-does-not-add-chain-transaction', replay.status_code == 200
                  and w3.eth.get_transaction_count(accounts['recipient'].address) == nonce + 1)
            second = client.post(assessments.BASE, json=body, headers=dict(headers, **{'Idempotency-Key': str(uuid.uuid4())}))
            check('second-logical-assessment-refused', second.status_code == 409)
            phase = 'open confirmed justification and signed exchange'
            detail = client.get(assessments.BASE + '/' + operation + '/justification', headers=headers)
            check('local-justification-verified-against-live-history', detail.status_code == 200 and detail.json().get('justification') == body['justification'])
            from cryptography.hazmat.primitives.asymmetric import ed25519
            import base64
            signing = {org: ed25519.Ed25519PrivateKey.generate() for org in (ORG_B, ORG_C)}
            def entry(org):
                return dict(org_id=org, status='active', request_signing_keys=[dict(kid='sig-2026', alg='Ed25519',
                    not_before='2026-01-01T00:00:00Z', public_key=base64.urlsafe_b64encode(
                        signing[org].public_key().public_bytes_raw()).decode().rstrip('='))])
            directory.entry = entry
            def download(org, kind):
                target = assessments.EXCHANGE.format(publication_id=PUB, version=1) + '/' + kind
                signed = sign_headers(signing[org], chain_id=20261, org_id=org, kid='sig-2026', recipient_org_id=ORG_A,
                                      method='GET', target=target)
                return client.get(target, headers=signed)
            blob = download(ORG_B, 'package'); envelope_response = download(ORG_B, 'key-envelope')
            check('producer-receives-confirmed-ciphertext-and-own-envelope', blob.status_code == 200 and envelope_response.status_code == 200)
            env = envelope_response.json()
            key = envelopes.KeyRing(ORG_B, {env['kid']: RSA[ORG_B]}).unwrap(envelopes.Envelope.from_manifest_entry(env, publication_id=PUB, version=1))
            clear = packets.open_packet(blob.content, key, packets.PacketContext(PUB, 1, ORG_A), task['justification_sha256'], profile=assessments.PROFILE)
            check('producer-decrypts-authenticated-protected-detail', clear['content']['justification'] == body['justification'])
            check('outsider-denied-package-and-envelope', all(download(ORG_C, kind).status_code == 404 for kind in ('package', 'key-envelope')))
            if args.partner_view:
                phase = 'consult partner assessments (US-045)'
                from assessment_view_recipe import exercise
                exercise(root=ROOT, work=work, stack=stack, launch=launch, await_ready=await_ready, free_port=free_port,
                    check=check, w3=w3, rpc=rpc, manifest_file=manifest_file, contracts=contracts, accounts=accounts,
                    transact=transact, owner=app, owner_http=client, signing=signing, rsa=RSA,
                    pub=PUB, assessor=ORG_A, producer=ORG_B, other=ORG_C, expected=body['justification'])
            phase = 'revoke recipient rights and recheck access'
            transact(contracts['PublicationRegistry'].functions.updateRecipients(PUB, 1, [ORG_C]), 'producer')
            check('current-rights-change-blocks-future-detail-transfer', download(ORG_B, 'package').status_code == 404)
            report['receipt_block'] = task['tx']['block_number']
            public_report = json.dumps(report)
            if body['justification'] in public_report or any(account.key.hex() in public_report for account in accounts.values()):
                report = dict(story='US-044', passed=False, checks=[])
                raise RuntimeError('Private test value in public report')
            report['passed'] = True
        except Exception as error:
            report.update(passed=False, failure_phase=phase, failure_type=type(error).__name__)
            if args.diagnostics:
                with args.diagnostics.open('xb') as diagnostic:
                    recovery.protect(args.diagnostics)
                    diagnostic.write(traceback.format_exc().encode())
                    for name in ('deployment', 'blockchain'):
                        path = work / (name + '.log')
                        if path.exists(): diagnostic.write(path.read_bytes())
            print(report.get('story', 'US-044') + ' failed during: ' + phase, file=sys.stderr)
        finally:
            report['cleanup_completed'] = True
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                    try: process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        process.kill(); process.wait(timeout=5)
            stack.close()
            gc.collect()  # Release temporary SQLite connection cycles before Windows directory cleanup.
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f"{report['story']}: {len(report['checks'])} checks; passed={report['passed']}")
    return 0 if report['passed'] else 1


if __name__ == '__main__': raise SystemExit(main())
