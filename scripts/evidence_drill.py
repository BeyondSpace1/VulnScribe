"""Single-threaded, single-record exercise. No external evidence or disk access."""

import hmac
import secrets
from dataclasses import dataclass, field
from uuid import UUID

from scripts.evidence_policy import Event, Operation, Policy, Record


class Refused(RuntimeError):
    """No payload or provider diagnostic in the refusal."""


def _tag(key, previous, event):
    data = f"{event.operation.name}:{event.job.hex}:{event.revision}:{int(event.allowed)}"
    return hmac.digest(key, previous + data.encode("ascii"), "sha256")


class Journal:
    """Keep the verifier's current head and key outside the backup."""

    def __init__(self):
        self._key = secrets.token_bytes(32)
        self.entries = []
        self._head = bytes(32)
        self._count = 0

    @property
    def checkpoint(self):
        return self._count

    def continuous(self, checkpoint):
        if len(self.entries) != self._count or checkpoint not in (None, self._count):
            return False
        previous = bytes(32)
        for event in self.entries:
            if (type(event) is not Event or type(event.job) is not UUID
                    or type(event.allowed) is not bool
                    or type(event.operation) is not Operation or type(event.revision) is not int):
                return False
            previous = _tag(self._key, previous, event)
        return hmac.compare_digest(previous, self._head)

    def append(self, event):
        if not self.continuous(None):
            return False
        tag = _tag(self._key, self._head, event)
        self.entries.append(event)
        self._head = tag
        self._count += 1
        return True


@dataclass(frozen=True)
class Snapshot:
    nonce: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)


class Custody:
    """One volatile key per encryption. The fixture never serializes keys."""

    def __init__(self):
        self._keys = {}

    def seal(self, record):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        key = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)
        blob = AESGCM(key).encrypt(nonce, b"synthetic report", _binding(record))
        self._keys[record] = key
        return Snapshot(nonce, blob)

    def verify(self, record, snapshot):
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        if (type(snapshot) is not Snapshot or type(snapshot.nonce) is not bytes
                or type(snapshot.ciphertext) is not bytes or len(snapshot.nonce) != 12
                or len(snapshot.ciphertext) != 32):
            raise Refused
        try:
            data = AESGCM(self._keys[record]).decrypt(
                snapshot.nonce, snapshot.ciphertext, _binding(record)
            )
        except (KeyError, InvalidTag):
            raise Refused from None
        if data != b"synthetic report":
            raise Refused

    def retire(self, record):
        self._keys.pop(record, None)


def _binding(record):
    return (f"fixture-v1:{record.owner.hex}:{record.job.hex}:"
            f"{record.revision}:{record.expires}").encode("ascii")


class Drill:
    """Simulate loss of the data copy while independent authority stays live."""

    def __init__(self, policy: Policy, record: Record):
        self.policy = policy
        self.record = record
        self.custody = Custody()
        self.live = None
        self.deleted = False
        self.saved = False

    def _check(self, action):
        if (self.deleted or self.policy.authority.current(self.record.job) != self.record
                or not self.policy.decide(self.record.job, action)):
            raise Refused

    def save(self):
        if self.saved:
            raise Refused
        self._check(Operation.SAVE)
        self.live = self.custody.seal(self.record)
        self.saved = True

    def verify_read(self):
        self._check(Operation.READ)
        self.custody.verify(self.record, self.live)

    def quarantine(self):
        self.live = None

    def recover(self, backup):
        if self.live is not None or not self.saved or self.deleted:
            raise Refused
        self._check(Operation.REOPEN)
        self.custody.verify(self.record, backup)
        # Re-key the fixed fixture. Authority must separately lift quarantine.
        self.live = self.custody.seal(self.record)

    def dispose(self):
        expired = False
        if not self.deleted:
            now = self.policy.authority.clock()
            expired = type(now) is int and now >= self.record.expires
            if not expired:
                self._check(Operation.DELETE)
            self.deleted = True
        try:
            if expired:
                event = Event(Operation.DELETE, self.record.job, self.record.revision, True)
                if self.policy.audit.append(event) is not True:
                    raise Refused
        finally:
            # Keep the tombstone even when retirement needs a retry.
            self.custody.retire(self.record)
            self.live = None
