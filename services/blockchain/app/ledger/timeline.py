"""Chronologie d'une publication (SCRUM-57 / US-041).

Projection en lecture seule, construite à partir de :
- l'**index des événements confirmés** (US-027) : seules entrées présentées comme confirmées, dans l'ordre
  des blocs (V1 → V2 → retrait, changements de destinataires, évaluations US-043) ;
- les **lectures confirmées du registre** : droits courants de l'organisation appelante (producteur ou
  destinataire courant de chaque version) et statut courant ;
- les **tâches de transaction de cette instance** (TxStore) : en attente, confirmées mais pas encore indexées,
  ou en échec. Elles ne sont jamais mêlées aux entrées confirmées (CA4).

Filtrage selon les droits courants (CA3) : la liste des destinataires n'est donnée qu'au producteur ;
l'empreinte du chiffré et le détail des évaluations ne sont donnés qu'au producteur et aux destinataires
courants de la version concernée. Les autres ne voient que la structure (version, statut, transaction).
Aucune donnée hors chaîne n'est lue ici : le contenu reste soumis à US-029.
"""
from __future__ import annotations

from datetime import datetime, timezone

from ztc_auth import ProblemError

from app.ledger.commands import VERDICT_NAMES

PUBLICATION_EVENTS = {"PublicationVersionPublished": "published", "PublicationRecipientsUpdated": "recipients_updated",
                      "PublicationWithdrawn": "withdrawn"}
ASSESSMENT_EVENT = "AssessmentSubmitted"
STATUS = {1: "active", 2: "withdrawn"}
MAX_TASKS = 100


def _hex(value) -> str:
    text = str(value).lower()
    return text if text.startswith("0x") else "0x" + text


def _bytes32(value: str) -> bytes:
    return bytes.fromhex(value[2:])


def _iso(seconds: int) -> str:
    return datetime.fromtimestamp(int(seconds), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class TimelineReader:
    def __init__(self, ledger, indexer, org_id: str) -> None:
        self.ledger, self.indexer, self.org_id = ledger, indexer, org_id.lower()

    # ------------------------------------------------------------------ sources
    def _indexed(self, publication_id: str) -> tuple[list[dict], dict]:
        if self.indexer is None:
            raise ProblemError("CHAIN_UNREACHABLE", "Index des événements non configuré sur cette instance.")
        try:
            events = self.indexer.events()
            state = self.indexer.status()
        except Exception:  # noqa: BLE001 - index illisible : refus, jamais une chronologie vide trompeuse
            raise ProblemError("CHAIN_UNREACHABLE", "Index des événements illisible.") from None
        mine = []
        for event in events:
            args = event.get("args") or {}
            if str(args.get("publicationId", "")).lower() != publication_id:
                continue
            if (event["contract"] == "PublicationRegistry" and event["event"] in PUBLICATION_EVENTS) or (
                    event["contract"] == "AssessmentRegistry" and event["event"] == ASSESSMENT_EVENT):
                mine.append(event)
        mine.sort(key=lambda e: (int(e["block_number"]), int(e["log_index"])))
        return mine, state

    def _index_state(self, state: dict) -> dict:
        checkpoint = state.get("checkpoint")
        try:
            head = int(self.ledger.w3.eth.block_number)
        except Exception:  # noqa: BLE001 - tête inconnue : l'index n'est pas déclaré à jour
            head = None
        lag = None if head is None or checkpoint is None else max(0, head - int(checkpoint))
        degraded = bool(state.get("degraded"))
        return {"degraded": degraded, "checkpoint": checkpoint, "head": head, "lag_blocks": lag,
                "up_to_date": not degraded and lag is not None and lag <= getattr(self.indexer, "confirmations", 0)}

    def _registry_rights(self, publication_id: str, versions: list[int]) -> dict:
        """Droits courants relus dans le registre : auteur, statut, et destinataire courant par version."""
        if not versions:
            return {"author": None, "status": None, "recipient_of": set()}
        try:
            registry = self.ledger._contract("PublicationRegistry")
            pub = _bytes32(publication_id)
            org = _bytes32(self.org_id)
            first = registry.functions.getVersion(pub, versions[0]).call()
            author = "0x" + bytes(first[0]).hex()
            status = STATUS.get(int(registry.functions.publicationStatus(pub).call()))
            recipient_of = {v for v in versions if bool(registry.functions.isRecipient(pub, v, org).call())}
        except ProblemError:
            raise
        except Exception:  # noqa: BLE001 - droits illisibles : aucun détail par défaut
            raise ProblemError("CHAIN_UNREACHABLE", "Droits courants illisibles dans le registre.") from None
        if status is None:
            raise ProblemError("CHAIN_UNREACHABLE", "Réponse du registre incohérente.")
        return {"author": author, "status": status, "recipient_of": recipient_of}

    def _block_times(self, blocks: set[int]) -> dict[int, str]:
        times = {}
        for number in sorted(blocks):
            try:
                times[number] = _iso(self.ledger.w3.eth.get_block(number)["timestamp"])
            except Exception:  # noqa: BLE001 - date d'affichage seulement : omise si illisible
                continue
        return times

    # ------------------------------------------------------------------ projection
    def timeline(self, publication_id: str) -> dict:
        publication_id = publication_id.lower()
        events, state = self._indexed(publication_id)
        index = self._index_state(state)
        versions = sorted({int(e["args"]["version"]) for e in events if e["event"] == "PublicationVersionPublished"})
        rights = self._registry_rights(publication_id, versions)
        producer = rights["author"] is not None and rights["author"] == self.org_id
        times = self._block_times({int(e["block_number"]) for e in events})

        entries = []
        for event in events:
            entries.append(self._entry(event, producer, rights["recipient_of"], times))
        indexed_hashes = {e["tx"]["tx_hash"] for e in entries}
        tasks = self._tasks(publication_id, indexed_hashes)

        if not entries and not tasks and index["up_to_date"]:
            raise ProblemError("NOT_FOUND", "Aucune entrée confirmée ni opération en cours pour cette référence.")
        if producer:
            access = "producer"
        elif rights["recipient_of"]:
            access = "recipient"
        else:
            access = "metadata"
        return {"publication_id": publication_id, "access": access, "current_status": rights["status"],
                "author_org_id": rights["author"], "entries": entries, "tasks": tasks, "index": index}

    def _entry(self, event: dict, producer: bool, recipient_of: set[int], times: dict[int, str]) -> dict:
        args = event["args"]
        block = int(event["block_number"])
        entry = {"state": "confirmed",
                 "tx": {"tx_hash": _hex(event["tx_hash"]), "block_number": block, "log_index": int(event["log_index"])}}
        if block in times:
            entry["tx"]["confirmed_at"] = times[block]
        name = event["event"]
        if name == ASSESSMENT_EVENT:
            version = int(args["version"])
            entry.update(kind="assessed", version=version)
            if producer or version in recipient_of:
                verdict = VERDICT_NAMES.get(int(args.get("verdict", 0)))
                entry.update(assessor_org_id=_hex(args["assessorOrgId"]), verdict=verdict,
                             confidence=int(args.get("confidence", 0)),
                             justification_sha256=_hex(args["justificationHash"]))
            return entry
        kind = PUBLICATION_EVENTS[name]
        entry["kind"] = kind
        if kind == "withdrawn":
            entry["author_org_id"] = _hex(args["authorOrgId"])
            return entry
        version = int(args["version"])
        entry["version"] = version
        visible = producer or version in recipient_of
        recipients = [_hex(r) for r in (args.get("recipients") if kind == "published" else args.get("newRecipients")) or []]
        entry["recipients_count"] = len(recipients)
        entry["includes_you"] = self.org_id in recipients
        if kind == "published":
            entry["author_org_id"] = _hex(args["authorOrgId"])
            entry["previous_version"] = int(args.get("previousVersion") or 0) or None
            if visible:
                entry["ciphertext_hash"] = _hex(args["ciphertextHash"])
        else:
            previous = [_hex(r) for r in args.get("previousRecipients") or []]
            entry["previous_count"] = len(previous)
        if producer:  # qui reçoit quoi : décision de partage du producteur seulement
            entry["recipients"] = recipients
            if kind == "recipients_updated":
                entry["previous_recipients"] = [_hex(r) for r in args.get("previousRecipients") or []]
        return entry

    def _tasks(self, publication_id: str, indexed_hashes: set[str]) -> list[dict]:
        """Opérations de cette instance : jamais présentées comme confirmées tant qu'elles ne sont pas indexées."""
        out = []
        for task, version in self.ledger.store.tasks_for(publication_id, MAX_TASKS):
            tx_hash = (task.tx_hash or "").lower() or None
            if tx_hash and tx_hash in indexed_hashes:
                continue  # déjà présente comme entrée confirmée
            if task.state in ("pending", "submitted"):
                state = "pending"
            elif task.state == "confirmed":
                state = "awaiting_index"  # reçu minée, pas encore dans l'index : pas affichée comme confirmée
            else:
                state = task.state  # reverted | failed
            item = {"operation_id": task.operation_id, "action": task.action, "version": version, "state": state,
                    "created_at": task.created_at}
            if tx_hash:
                item["tx_hash"] = tx_hash
            out.append(item)
        return out
