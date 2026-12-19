"""Operator-only logical recovery. Current restrictions and audit never come from backup."""
import hmac
from dataclasses import dataclass

from guardian.contracts import canonical, decode, digest
from guardian.core.execution import Change


@dataclass(frozen=True)
class Backup:
    payload: bytes
    signature: str


def capture(executor):
    """Snapshot a reviewed knowledge version, excluding authority and approval material."""
    with executor.anchor.lock:
        executor.verify()
        if executor.db.in_transaction:
            raise PermissionError("unstable checkpoint")
        active, generation = executor.store.state
        body = dict(schema=1, scope=executor.store.scope, active=active, generation=generation,
                    head=executor.anchor.head[1], records=executor.db.execute(
                        "SELECT * FROM records ORDER BY source").fetchall())
        payload = canonical(body)
        decode(payload)  # Enforce the same size limit on write and read.
        return Backup(payload, executor.anchor.sign(("backup-v1", digest(body))))


def prepare(executor, backup, requester):
    """Stage the direct predecessor only. Apply through normal approved rollback."""
    if type(backup) is not Backup or type(backup.signature) is not str:
        raise PermissionError("invalid backup")
    body = decode(backup.payload)
    if (canonical(body) != backup.payload or not backup.signature.isascii()
            or not hmac.compare_digest(backup.signature,
                                       executor.anchor.sign(("backup-v1", digest(body))))):
        raise PermissionError("untrusted snapshot")
    with executor.anchor.lock:
        executor.verify()
        db = executor.db
        active, generation = executor.store.state
        if (db.in_transaction or body["schema"] != 1 or body["scope"] != list(executor.store.scope)
                or body["generation"] >= generation or db.execute(
                    "SELECT parent FROM versions WHERE id=?", (active,)).fetchone() != (body["active"],)):
            raise PermissionError("incompatible snapshot")
        seq = body["generation"]
        if seq and db.execute("SELECT mac FROM receipts WHERE seq=?", (seq,)).fetchone() != (body["head"],):
            raise PermissionError("unrelated history")
        # No resurrection. Keep newer reviewed revisions and every current withdrawal.
        current = {row[0]: list(row) for row in db.execute("SELECT * FROM records")}
        for row in body["records"]:
            live = current.get(row[0])
            if not live or live[-1] < row[-1] or (live[-1] == row[-1] and live != row):
                raise PermissionError("unreconciled knowledge")
        # Existing rollback rechecks active lineage, generation, approval, policy,
        # cancellation, safety cases and integrity in the receipt transaction.
        return Change("restore-" + str(generation), "rollback", body["active"], 1,
                      generation, requester, digest(body), scope=executor.store.scope)
