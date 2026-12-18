"""SCRUM-33 / US-024 : stockage privÃ© et atomique des paquets.

Les enveloppes sont des **donnÃ©es de test** : leur chiffrement RSA-OAEP (US-023) n'existe pas.
"""
from __future__ import annotations

import copy
import errno
import json
import os
import re
import threading
from pathlib import Path

import pytest

from app import packets as pk
from app import storage as st
from app.storage import PacketStore, StorageError
from test_packets import INPUTS

VECTOR_CLEAR = INPUTS["plaintext_object"]

PUB = "0x" + "a1" * 32
PRODUCER = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"
ORG_C = "0x2e93efe371700d0a2e2a35b579c9885c438d9d9a52c919e15a9181f4cb39b8e5"
TEST_ENVELOPES = {PRODUCER: b"TEST-ONLY-enveloppe-producteur", ORG_B: b"TEST-ONLY-enveloppe-B"}


def packet(version: int = 1) -> pk.SealedPacket:
    """Paquet rÃ©el (US-022) construit sur le contenu du vecteur du contrat."""
    ctx = pk.PacketContext(PUB, version, PRODUCER)
    clear = {**copy.deepcopy(VECTOR_CLEAR), "publication_id": PUB, "version": version, "producer_org_id": PRODUCER}
    return pk.prepare(clear, ctx)


def put(store: PacketStore, sealed: pk.SealedPacket, version: int = 1, envelopes=None):
    return store.put(PUB, version, sealed.blob, sha256=sealed.ciphertext_sha256,
                     envelopes=TEST_ENVELOPES if envelopes is None else envelopes)


@pytest.fixture
def store(tmp_path) -> PacketStore:
    return PacketStore(tmp_path / "data")


# =========================================================================== CA1 : relecture aprÃ¨s redÃ©marrage
def test_relu_apres_redemarrage_memes_octets_et_hash(tmp_path):
    sealed = packet()
    first = PacketStore(tmp_path / "data")
    stored = put(first, sealed)
    del first  # Â« redÃ©marrage Â» : nouvelle instance sur le mÃªme volume
    again = PacketStore(tmp_path / "data")
    again.recover()
    read = again.get(PUB, 1)
    assert read.blob == sealed.blob and read.sha256 == sealed.ciphertext_sha256 == stored.sha256
    assert read.size == sealed.size and read.recipients == tuple(sorted(TEST_ENVELOPES))
    assert again.get_envelope(PUB, 1, ORG_B) == TEST_ENVELOPES[ORG_B]
    assert pk.open_packet(read.blob, sealed.key, sealed.context, read.sha256)["version"] == 1


def test_disposition_sur_disque(store):
    put(store, packet())
    directory = store.packets / PUB / "1"
    assert sorted(p.name for p in directory.iterdir()) == ["meta.json", "packet.cti1"]
    meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
    assert meta["state"] == "stored" and meta["size"] == (directory / "packet.cti1").stat().st_size
    assert "key" not in json.dumps(meta).lower().replace("envelopes", "")


# =========================================================================== CA2 : Ã©criture interrompue
@pytest.mark.parametrize("failing", ["second_file", "fsync", "rename"])
def test_ecriture_interrompue_jamais_disponible(store, monkeypatch, failing):
    sealed = packet()
    calls = {"write": 0}
    real_write, real_rename, real_fsync = st._write_file, os.rename, os.fsync

    def write(path, data):
        calls["write"] += 1
        if failing == "second_file" and calls["write"] == 2:
            raise OSError(errno.EIO, "panne simulÃ©e")
        real_write(path, data)

    def fsync(fd):
        if failing == "fsync":
            raise OSError(errno.EIO, "panne simulÃ©e")
        real_fsync(fd)

    def rename(src, dst):
        if failing == "rename":
            raise OSError(errno.EIO, "panne simulÃ©e")
        real_rename(src, dst)

    monkeypatch.setattr(st, "_write_file", write)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "rename", rename)
    with pytest.raises(StorageError) as exc:
        put(store, sealed)
    assert exc.value.code == "INTERNAL"
    monkeypatch.undo()
    with pytest.raises(StorageError) as exc:
        store.get(PUB, 1)
    assert exc.value.code == "NOT_FOUND"
    assert store.versions(PUB) == [] and list(store.tmp.iterdir()) == []
    assert put(store, sealed).sha256 == sealed.ciphertext_sha256  # une nouvelle tentative rÃ©ussit


def test_crash_pendant_l_ecriture_invisible_puis_nettoye(tmp_path):
    store = PacketStore(tmp_path / "data")
    sealed = packet()
    # processus tuÃ© en pleine Ã©criture : le rÃ©pertoire de prÃ©paration reste, incomplet
    staging = store.tmp / "crash"
    staging.mkdir()
    (staging / "packet.cti1").write_bytes(sealed.blob[: sealed.size // 2])
    restarted = PacketStore(tmp_path / "data")
    with pytest.raises(StorageError) as exc:
        restarted.get(PUB, 1)
    assert exc.value.code == "NOT_FOUND" and restarted.versions(PUB) == []
    assert restarted.recover() == 1 and list(restarted.tmp.iterdir()) == []


def test_fichier_final_altere_detecte(store):
    sealed = packet()
    put(store, sealed)
    path = store.packets / PUB / "1" / "packet.cti1"
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(bytes(data))
    with pytest.raises(StorageError) as exc:
        store.get(PUB, 1)
    assert exc.value.code == "HASH_MISMATCH"
    (store.packets / PUB / "1" / "meta.json").write_text("{tronquÃ©", encoding="utf-8")
    with pytest.raises(StorageError) as exc:
        store.get(PUB, 1)
    assert exc.value.code == "PACKAGE_UNAVAILABLE"


# =========================================================================== CA3 : ni URL directe ni traversÃ©e
@pytest.mark.parametrize("publication_id", [
    "../../etc", "0x" + "a1" * 31 + "/..", "0x" + "A1" * 32, "..", "", None, 12,
    "0x" + "a1" * 32 + "/../" + "b2" * 32, "0x" + "a1" * 32 + "\\..",
])
def test_identifiant_de_publication_hostile_refuse(store, publication_id):
    sealed = packet()
    for call in (lambda: store.put(publication_id, 1, sealed.blob, sha256=sealed.ciphertext_sha256,
                                   envelopes=TEST_ENVELOPES),
                 lambda: store.get(publication_id, 1), lambda: store.delete(publication_id, 1)):
        with pytest.raises(StorageError) as exc:
            call()
        assert exc.value.code == "VALIDATION_FAILED"
    assert not any(p for p in store.root.parent.iterdir() if p.name not in {"data"})


@pytest.mark.parametrize("version", [0, -1, 65536, "1", "1/../2", 1.0, True, None])
def test_version_hostile_refusee(store, version):
    with pytest.raises(StorageError) as exc:
        store.get(PUB, version)
    assert exc.value.code == "VALIDATION_FAILED"


@pytest.mark.parametrize("org_id", ["../x", "0x" + "b2" * 31, ORG_B.upper()])
def test_organisation_d_enveloppe_hostile_refusee(store, org_id):
    sealed = packet()
    with pytest.raises(StorageError):
        put(store, sealed, envelopes={org_id: b"TEST-ONLY"})
    put(store, sealed)
    with pytest.raises(StorageError) as exc:
        store.get_envelope(PUB, 1, org_id)
    assert exc.value.code == "VALIDATION_FAILED"


def test_enveloppe_d_une_autre_organisation_jamais_servie(store):
    put(store, packet())
    with pytest.raises(StorageError) as exc:
        store.get_envelope(PUB, 1, ORG_C)
    assert exc.value.code == "ACCESS_DENIED"


def test_lien_symbolique_vers_l_exterieur_refuse(store, tmp_path):
    outside = tmp_path / "dehors"
    outside.mkdir()
    try:
        (store.packets / PUB).symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("crÃ©ation de lien symbolique non autorisÃ©e sur ce systÃ¨me")
    with pytest.raises(StorageError) as exc:
        put(store, packet())
    assert exc.value.code == "VALIDATION_FAILED" and list(outside.iterdir()) == []


def test_aucune_route_ne_sert_les_paquets(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from app import main

    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    app = main.create_app()
    store = app.state.packet_store
    put(store, packet())
    paths = {getattr(r, "path", "") for r in app.routes}
    # US-021 : brouillons ; US-020 : annuaire et clé publique ; US-026 : lancement de la publication ; US-037 : relance.
    # Aucune ne sert un fichier de paquet, sauf l'API d'échange US-029 : requêtes signées et droits relus
    # dans le registre avant toute transmission (tests/test_exchange.py).
    from app import exchange, assessments
    assert paths <= {exchange.PACKAGE_PATH, exchange.ENVELOPE_PATH, main.HEALTH_PATH, main.DRAFTS_PATH, main.DRAFT_PATH, main.PREVIEW_PATH, main.PUBLISH_PATH, main.RETRY_PATH,
                     main.ASSESSMENT_VIEW_PATH, main.ASSESSMENT_VIEW_PATH + "/{assessor_org_id}/justification",  # US-045 : avis et détail vérifié
                     assessments.BASE, assessments.BASE + "/{operation_id}", assessments.BASE + "/{operation_id}/justification",
                     assessments.EXCHANGE + "/package", assessments.EXCHANGE + "/key-envelope",  # US-044 : contrôle signé et reçu confirmé
                     main.DIRECTORY_PATH, main.KEY_PATH, main.CATALOG_PATH, main.CATALOG_ENTRY_PATH,
                     main.RECEPTIONS_PATH, main.RECEPTION_PATH, main.RECEPTION_PREVIEW_PATH, main.RECEPTION_IMPORT_PATH,
                     main.RECEPTION_RETRY_PATH,  # US-058 : état JSON, aucun fichier de paquet
                     main.WITHDRAW_PATH, main.WITHDRAWAL_PATH,  # US-039 : retrait (état de tâche, aucun fichier)
                     main.RECIPIENTS_PATH,  # US-040 : droits et état de tâche, aucune clé ni fichier

                     main.CORRECTION_PATH,  # US-038 : source et droits, aucun fichier
                     main.RECEPTION_COMPARISON_PATH,  # US-042 : comparaison vérifiée, aucun fichier
                     "/api/v1/sharing/operations/status", "/api/v1/sharing/operations/traces/{trace_id}",
                     "/api/v1/sharing/directory/encryption-key",
                     "/api/v1/sharing/directory/organizations/{org_id}/encryption-keys/{kid}"}, paths  # aucune route de fichier ni de téléchargement
    with TestClient(app) as client:
        for url in (f"/data/packets/{PUB}/1/packet.cti1", f"/packets/{PUB}/1", "/../data/packets",
                    f"/internal/sharing/packets/{PUB}/1", "/api/v1/sharing/catalog"):
            assert client.get(url).status_code in (401, 404), url


def test_volume_prive_jamais_monte_dans_la_passerelle_ou_nginx():
    here = Path(__file__).resolve()
    compose = here.parents[3] / "compose.yaml" if len(here.parents) > 3 else None
    if compose is None or not compose.exists():
        pytest.skip("compose.yaml absent (image) : vÃ©rifiÃ© dans le dÃ©pÃ´t et par docker compose config")
    mounts: dict[str, set[str]] = {}
    service = None
    for line in compose.read_text(encoding="utf-8").splitlines():
        header = re.match(r"^  ([a-z0-9-]+):\s*$", line)
        if header:
            service = header.group(1)
        for volume in re.findall(r"(sharing-org-[ab]-data):/", line):
            mounts.setdefault(volume, set()).add(service)
    assert mounts == {"sharing-org-a-data": {"sharing-org-a"}, "sharing-org-b-data": {"sharing-org-b"}}, mounts


# =========================================================================== CA4 : disque plein, conflit
def test_disque_plein_erreur_sans_ecraser_la_version_confirmee(store, monkeypatch):
    sealed = packet()
    put(store, sealed)
    store.confirm(PUB, 1)
    other = packet(2)

    def full(path, data):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(st, "_write_file", full)
    with pytest.raises(StorageError) as exc:
        put(store, other, version=2)
    assert exc.value.code == "INTERNAL" and "espace disque" in exc.value.message
    monkeypatch.undo()
    assert store.versions(PUB) == [1] and list(store.tmp.iterdir()) == []
    kept = store.get(PUB, 1)
    assert kept.blob == sealed.blob and kept.state == "confirmed"


def test_conflit_de_version_sans_ecrasement(store):
    first, second = packet(), packet()
    put(store, first)
    store.confirm(PUB, 1)
    with pytest.raises(StorageError) as exc:
        put(store, second)  # mÃªme version, autre contenu
    assert exc.value.code == "CONFLICT"
    with pytest.raises(StorageError) as exc:
        put(store, first, envelopes={PRODUCER: b"TEST-ONLY-autre"})  # mÃªmes octets, autres enveloppes
    assert exc.value.code == "CONFLICT"
    assert store.get(PUB, 1).blob == first.blob


def test_conflit_aussi_avant_confirmation(store):
    put(store, packet())
    with pytest.raises(StorageError) as exc:
        put(store, packet())
    assert exc.value.code == "CONFLICT"


def test_reprise_identique_idempotente(store):
    sealed = packet()
    a = put(store, sealed)
    b = put(store, sealed)
    assert a == b and store.versions(PUB) == [1]


@pytest.mark.parametrize("attempt", range(10))
def test_ecritures_concurrentes_une_seule_gagne(store, attempt):
    candidates = [packet() for _ in range(8)]
    outcomes = []
    start = threading.Barrier(8)

    def worker(sealed):
        try:
            start.wait(timeout=10)
            put(store, sealed)
            outcomes.append(("ok", sealed.ciphertext_sha256))
        except StorageError as exc:
            outcomes.append((exc.code, None))

    threads = [threading.Thread(target=worker, args=(c,)) for c in candidates]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    winners = [h for code, h in outcomes if code == "ok"]
    assert len(winners) == 1 and sorted(c for c, _ in outcomes).count("CONFLICT") == 7, outcomes
    assert store.get(PUB, 1).sha256 == winners[0]


def test_suppression_refusee_si_confirmee_permise_sinon(store):
    put(store, packet())
    put(store, packet(2), version=2)
    store.confirm(PUB, 1)
    with pytest.raises(StorageError) as exc:
        store.delete(PUB, 1)
    assert exc.value.code == "CONFLICT"
    store.delete(PUB, 2)
    assert store.versions(PUB) == [1]
    with pytest.raises(StorageError) as exc:
        store.delete(PUB, 2)
    assert exc.value.code == "NOT_FOUND"


@pytest.mark.parametrize("change,code", [
    (lambda s: {"blob": s.blob, "sha256": "0x" + "00" * 32}, "HASH_MISMATCH"),
    (lambda s: {"blob": s.blob, "sha256": "pas-un-hash"}, "VALIDATION_FAILED"),
    (lambda s: {"blob": b"PK\x03\x04" + bytes(40), "sha256": s.ciphertext_sha256}, "FORMAT_INVALID"),
    (lambda s: {"blob": "texte", "sha256": s.ciphertext_sha256}, "VALIDATION_FAILED"),
], ids=["hash-different", "hash-mal-forme", "pas-cti1", "pas-binaire"])
def test_paquet_ou_empreinte_invalides_refuses(store, change, code):
    args = change(packet())
    with pytest.raises(StorageError) as exc:
        store.put(PUB, 1, args["blob"], sha256=args["sha256"], envelopes=TEST_ENVELOPES)
    assert exc.value.code == code and store.versions(PUB) == []


@pytest.mark.parametrize("envelopes", [{}, {PRODUCER: b""}, {PRODUCER: b"x" * 4097}, {PRODUCER: "texte"},
                                       {("0x" + f"{i:064x}"): b"TEST" for i in range(1, 35)}],
                         ids=["aucune", "vide", "trop-grande", "pas-binaire", "trop-nombreuses"])
def test_enveloppes_invalides_refusees(store, envelopes):
    with pytest.raises(StorageError) as exc:
        put(store, packet(), envelopes=envelopes)
    assert exc.value.code == "VALIDATION_FAILED"


def test_messages_sans_chemin_absolu(store, monkeypatch):
    monkeypatch.setattr(st, "_write_file", lambda p, d: (_ for _ in ()).throw(OSError(errno.EIO, str(p))))
    with pytest.raises(StorageError) as exc:
        put(store, packet())
    assert str(store.root) not in str(exc.value)
