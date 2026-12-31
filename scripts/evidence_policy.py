"""Offline Phase 1.6 decision model. Synthetic metadata only, no storage adapter."""

from dataclasses import dataclass
from enum import Enum, auto
from typing import Protocol
from uuid import UUID


class Operation(Enum):
    SAVE = auto()
    READ = auto()
    EXPORT = auto()
    DELETE = auto()
    REOPEN = auto()


@dataclass(frozen=True)
class Record:
    job: UUID
    owner: UUID
    revision: int
    expires: int


@dataclass(frozen=True)
class Grant:
    record: Record
    reviewer: UUID
    expires: int


@dataclass(frozen=True)
class Recovery:
    operator: UUID
    reviewer: UUID
    checkpoint: int


@dataclass(frozen=True)
class Event:
    operation: Operation
    job: UUID
    revision: int
    allowed: bool


class Authority(Protocol):
    """Trusted bindings come from outside the request and the backup."""

    def identity(self) -> UUID | None: ...
    def clock(self) -> int: ...
    def current(self, job: UUID) -> Record | None: ...
    def grant(self, job: UUID, actor: UUID) -> Grant | None: ...
    def retention_deadline(self, job: UUID) -> int | None: ...
    def destination_verified(self, record: Record) -> bool: ...
    def deleted(self, job: UUID) -> bool: ...
    def quarantined(self, job: UUID) -> bool: ...
    def approval(self, record: Record) -> Recovery | None: ...


class Provider(Protocol):
    """No default implementation. No caller-supplied keys or algorithm names."""

    def approved(self) -> bool: ...
    def key_available(self, record: Record) -> bool: ...
    def integrity_verified(self, record: Record) -> bool: ...
    def recovery_verified(self, record: Record, approval: Recovery) -> bool: ...


class Audit(Protocol):
    def continuous(self, checkpoint: int | None) -> bool: ...
    def append(self, event: Event) -> bool: ...


def _identifier(value):
    return type(value) is UUID and value.int != 0


def _positive(value):
    return type(value) is int and value > 0


@dataclass(frozen=True)
class Policy:
    authority: Authority
    provider: Provider
    audit: Audit

    def decide(self, job: UUID, operation: Operation) -> bool:
        """A simulation result only. Never a reusable authorization token."""
        if not _identifier(job) or type(operation) is not Operation:
            return False
        revision = 0
        try:
            record = self.authority.current(job)
            if (type(record) is not Record or not _identifier(record.job)
                    or record.job != job or not _positive(record.revision)):
                allowed = False
            else:
                revision = record.revision
                allowed = self._evaluate(record, operation)
        except (OSError, RuntimeError, ValueError, TypeError, LookupError):
            allowed = False
        try:
            accepted = self.audit.append(Event(operation, job, revision, allowed))
        except (OSError, RuntimeError, ValueError, TypeError, LookupError):
            return False
        return accepted is True and allowed is True

    def _evaluate(self, record, operation):
        authority = self.authority
        actor = authority.identity()
        now = authority.clock()
        if not _identifier(actor) or not _identifier(record.owner) or not _positive(now):
            return False
        if authority.deleted(record.job) is not False:
            return False
        if operation is Operation.DELETE:
            # Request a tombstone only. No read or decryption permission.
            return actor == record.owner
        deadline = authority.retention_deadline(record.job)
        if (not _positive(deadline) or not _positive(record.expires)
                or not now < record.expires <= deadline):
            return False
        recovery = operation is Operation.REOPEN
        if authority.quarantined(record.job) is not recovery:
            return False
        checkpoint = None
        if recovery:
            approval = authority.approval(record)
            if (type(approval) is not Recovery or not _identifier(approval.operator)
                    or not _identifier(approval.reviewer) or actor != approval.operator
                    or actor == approval.reviewer or not _positive(approval.checkpoint)):
                return False
            checkpoint = approval.checkpoint
            if self.provider.recovery_verified(record, approval) is not True:
                return False
        elif actor != record.owner:
            if operation is not Operation.READ:
                return False
            grant = authority.grant(record.job, actor)
            if (type(grant) is not Grant or type(grant.record) is not Record
                    or not _identifier(grant.reviewer) or grant.record != record
                    or grant.reviewer != actor or not _positive(grant.expires)
                    or not now < grant.expires <= record.expires):
                return False
        return (
            authority.destination_verified(record) is True
            and self.provider.approved() is True
            and self.provider.key_available(record) is True
            and self.provider.integrity_verified(record) is True
            and self.audit.continuous(checkpoint) is True
        )
