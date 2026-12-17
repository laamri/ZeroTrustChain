"""Real Sharing/CTI crypto and metadata for recovery; MISP and chain providers are test doubles.

Runs in a disposable container. No operator keys, databases or validators are used.
"""
import argparse
from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'services/sharing'), str(ROOT / 'tools')]
from cryptography.hazmat.primitives import serialization
import httpx
from fastapi.testclient import TestClient
import recovery


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare(root):
    a, b = root / 'org-a', root / 'org-b'
    a.mkdir(parents=True); b.mkdir()
    os.environ.update(ORG_SLUG='org-a', ORG_ID='0x' + '1' * 64, DATA_DIR=str(a / 'sharing'),
                      SHARING_CALLER_PUBLIC_DIR=str(root / 'caller-pub'), PUBLICATION_RECOVERY_INTERVAL='0')
    from tests import test_exchange as fixture
    from app import main, envelopes
    from app.receptions import RequestSigner
    cti_imports = load('cti_imports', ROOT / 'services/cti/app/imports.py')
    chain = fixture.Chain()
    chain.statuses[fixture.ORG_A] = 'active'
    os.environ['ORG_ID'] = fixture.ORG_A
    producer = main.create_app(chain=chain, directory=fixture.Directory())
    digest = fixture.publish(producer)
    producer_http = TestClient(producer)

    class Directory:
        def entry(self, org):
            return {'org_id': org, 'exchange_endpoint': 'https://producer.recovery.test', 'status': 'active'}
        def request_signer(self):
            return RequestSigner(fixture.ORG_B, f'{fixture.ORG_B[2]}-sig-2026', fixture.SIGNING[fixture.ORG_B], 20261)

    def transport(request):
        response = producer_http.get(request.url.raw_path.decode(), headers=dict(request.headers))
        return httpx.Response(response.status_code, content=response.content, headers=dict(response.headers))

    class Cti:
        event = None
        def write_import(self, payload):
            event_id, event = cti_imports.to_import_event(cti_imports.parse_import(payload), fixture.ORG_B)
            self.event = event
            return {'misp_event_uuid': event_id, 'already_imported': False}

    os.environ.update(ORG_ID=fixture.ORG_B, ORG_SLUG='org-b', DATA_DIR=str(b / 'sharing'))
    cti = Cti()
    recipient = main.create_app(chain=chain, directory=Directory(), cti=cti,
        exchange_transport=httpx.MockTransport(transport),
        keyring=lambda: envelopes.KeyRing(fixture.ORG_B, {f'{fixture.ORG_B[2]}-enc-2026': fixture.RSA[fixture.ORG_B]}))
    principal = SimpleNamespace(user_id='6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b')
    task, _ = recipient.state.receiver.start(principal, '9a1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b',
        {'publication_id': fixture.PUB, 'version': 1})
    imported, _ = recipient.state.receiver.confirm_import(principal, task['import_id'], '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b')
    if imported['state'] != 'imported': raise AssertionError('Source import incomplete')
    for directory, org in ((a, fixture.ORG_A), (b, fixture.ORG_B)):
        keys = directory / 'keys'; keys.mkdir(mode=0o700)
        key = keys / 'encryption_private.pem'
        key.write_bytes(fixture.RSA[org].private_bytes(serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        key.chmod(0o600)
    original = fixture.FILTERED['Event']
    source_event = {**original, 'Tag': original.get('Tag', [])}
    metadata = dict(publication_id=fixture.PUB, digest=digest, author=fixture.ORG_A, recipient=fixture.ORG_B,
                    kid=f'{fixture.ORG_B[2]}-enc-2026', import_id=task['import_id'],
                    source_event=source_event, imported_event=cti.event,
                    imported_uuid=imported['misp_event_uuid'])
    (root / 'expected.json').write_text(json.dumps(metadata), encoding='utf-8')
    producer_http.close()


def rebuild_index(path, metadata):
    module = load('recovery_indexer', ROOT / 'services/blockchain/app/ledger/indexer.py')
    args = dict(publicationId=metadata['publication_id'], version=1, authorOrgId=metadata['author'],
                ciphertextHash=metadata['digest'], recipients=[metadata['recipient']])
    log = {'event': 'PublicationVersionPublished', 'blockNumber': 9, 'logIndex': 0,
           'transactionHash': bytes.fromhex('ab' * 32), 'blockHash': bytes.fromhex('09' * 32), 'args': args}
    class Event:
        def get_logs(self, from_block, to_block):
            return [log] if from_block <= 9 <= to_block else []
    class Ledger:
        w3 = SimpleNamespace(eth=SimpleNamespace(block_number=9))
        manifest = {'contracts': {'PublicationRegistry': {'abi': [
            {'type': 'event', 'name': 'PublicationVersionPublished'}], 'mock': False, 'block_number': 1}}}
        def ensure_ready(self): return self.manifest
        def _require_chain_id(self): pass
        def _contract(self, name): return SimpleNamespace(events=SimpleNamespace(PublicationVersionPublished=Event()))
    index = module.EventIndexer(Ledger(), path)
    index.rebuild()
    if len(index.events()) != 1 or index.checkpoint() != 9: raise AssertionError('Index reconstruction failed')
    index.catch_up()
    if len(index.events()) != 1: raise AssertionError('Index replay duplicated proof')


def check_restored(root, expected):
    from app.storage import PacketStore
    from app.receptions import ReceptionStore
    from app import packets, envelopes
    metadata = json.loads(expected.read_text(encoding='utf-8'))
    packet = PacketStore(root / 'org-a/sharing').get(metadata['publication_id'], 1)
    if packet.sha256 != metadata['digest'] or packet.state != 'confirmed': raise AssertionError('Packet mismatch')
    receptions = ReceptionStore(root / 'org-b/sharing')
    row = receptions.get(metadata['import_id'])
    if row['state'] != 'imported' or row['misp_event_uuid'] != metadata['imported_uuid']:
        raise AssertionError('Imported-event link mismatch')
    blob, entry = receptions.load_material(metadata['import_id'])
    private = serialization.load_pem_private_key((root / 'org-b/keys/encryption_private.pem').read_bytes(), password=None)
    ring = envelopes.KeyRing(metadata['recipient'], {metadata['kid']: private})
    key = ring.unwrap(envelopes.Envelope.from_manifest_entry(entry, publication_id=metadata['publication_id'], version=1))
    clear = packets.open_packet(blob, key, packets.PacketContext(metadata['publication_id'], 1, metadata['author']),
                               expected_sha256=metadata['digest'])
    if clear['content']['Event']['info'] != metadata['source_event']['info']: raise AssertionError('Decryption mismatch')
    rebuild_index(root / 'rebuilt-index.sqlite3', metadata)
    return dict(packet_hash_preserved=True, recipient_decryption=True, import_link_preserved=True,
                index_rebuilt=True, duplicate_index_events=False, registry='simulated confirmed log provider')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('prepare', 'check'))
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--expected', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare':
        prepare(args.root)
        print('Recovery fixtures prepared')
    else:
        print(json.dumps(check_restored(args.root, args.expected), sort_keys=True))


if __name__ == '__main__': main()
