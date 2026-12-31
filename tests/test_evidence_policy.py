import unittest
from dataclasses import replace
from unittest.mock import Mock
from uuid import UUID

from scripts.evidence_policy import (
    Audit,
    Authority,
    Event,
    Grant,
    Operation,
    Policy,
    Provider,
    Record,
    Recovery,
)

OWNER, OTHER, JOB, WRONG = (UUID(int=n) for n in range(1, 5))
RECORD = Record(JOB, OWNER, 3, 200)


class EvidencePolicyTests(unittest.TestCase):
    def setUp(self):
        self.auth = Mock(spec=Authority)
        self.auth.current.return_value = RECORD
        self.auth.clock.return_value = 100
        self.auth.identity.return_value = OWNER
        self.auth.deleted.return_value = False
        self.auth.quarantined.return_value = False
        self.auth.retention_deadline.return_value = 210
        self.auth.destination_verified.return_value = True
        self.auth.grant.return_value = None
        self.provider = Mock(spec=Provider)
        self.audit = Mock(spec=Audit)
        self.policy = Policy(self.auth, self.provider, self.audit)
        for check in (self.provider.approved, self.provider.key_available,
                      self.provider.integrity_verified, self.provider.recovery_verified,
                      self.audit.continuous, self.audit.append):
            check.return_value = True

    def test_owner_and_cross_job(self):
        for action in (Operation.READ, Operation.SAVE, Operation.EXPORT, Operation.DELETE):
            self.assertTrue(self.policy.decide(JOB, action))
            self.assertFalse(self.policy.decide(WRONG, action))
        self.auth.identity.return_value = OTHER
        for action in Operation:
            self.assertFalse(self.policy.decide(JOB, action))

    def test_grant_is_current_read_only_and_revocable(self):
        self.auth.identity.return_value = OTHER
        self.auth.grant.return_value = Grant(RECORD, OTHER, 110)
        for action in Operation:
            self.assertEqual(self.policy.decide(JOB, action), action is Operation.READ)
        for grant in (Grant(RECORD, OTHER, 100), Grant(RECORD, OWNER, 110),
                      Grant(replace(RECORD, revision=2), OTHER, 110), None):
            self.auth.grant.return_value = grant
            self.assertFalse(self.policy.decide(JOB, Operation.READ))

    def test_storage_and_trust_failures(self):
        for check in (self.auth.destination_verified, self.provider.approved,
                      self.provider.key_available, self.provider.integrity_verified,
                      self.audit.continuous, self.audit.append):
            for value in (False, None, 1):
                check.return_value = value
                self.assertFalse(self.policy.decide(JOB, Operation.SAVE))
            check.return_value = True
        for deadline in (None, 199, True):
            self.auth.retention_deadline.return_value = deadline
            self.assertFalse(self.policy.decide(JOB, Operation.SAVE))

    def test_expiry_and_tombstone_survive_unavailable_keys(self):
        self.auth.clock.return_value = 200
        self.assertFalse(self.policy.decide(JOB, Operation.READ))
        self.provider.key_available.return_value = False
        self.assertTrue(self.policy.decide(JOB, Operation.DELETE))
        self.auth.deleted.return_value = True
        self.auth.clock.return_value = 100
        self.provider.key_available.return_value = True
        for action in Operation:
            self.assertFalse(self.policy.decide(JOB, action))

    def test_recovery_requires_separate_authority_and_checkpoint(self):
        self.auth.quarantined.return_value = True
        self.auth.approval.return_value = Recovery(OWNER, OTHER, 17)
        self.assertTrue(self.policy.decide(JOB, Operation.REOPEN))
        self.audit.continuous.assert_called_once_with(17)
        self.assertFalse(self.policy.decide(JOB, Operation.EXPORT))
        self.auth.deleted.return_value = True
        self.assertFalse(self.policy.decide(JOB, Operation.REOPEN))
        self.auth.deleted.return_value = False
        for check in (self.audit.continuous, self.provider.recovery_verified,
                      self.provider.integrity_verified, self.provider.approved):
            check.return_value = False
            self.assertFalse(self.policy.decide(JOB, Operation.REOPEN))
            check.return_value = True
        for approval in (None, Recovery(OWNER, OWNER, 17), Recovery(OTHER, OWNER, 17)):
            self.auth.approval.return_value = approval
            self.assertFalse(self.policy.decide(JOB, Operation.REOPEN))

    def test_exception_redaction_and_audit_failure(self):
        self.provider.approved.side_effect = RuntimeError("synthetic marker")
        self.assertFalse(self.policy.decide(JOB, Operation.READ))
        self.audit.append.assert_called_once_with(Event(Operation.READ, JOB, 3, False))
        self.provider.approved.side_effect = None
        self.audit.append.side_effect = OSError
        self.assertFalse(self.policy.decide(JOB, Operation.READ))

    def test_invalid_requests_never_reach_audit(self):
        self.assertFalse(self.policy.decide("private", Operation.READ))
        self.assertFalse(self.policy.decide(JOB, "private"))
        self.audit.append.assert_not_called()

    def test_unbound_identity_and_missing_time_deny(self):
        for actor in (None, UUID(int=0), str(OWNER), True):
            self.auth.identity.return_value = actor
            self.assertFalse(self.policy.decide(JOB, Operation.READ))
        self.auth.identity.return_value = OWNER
        for now in (None, 0, True, -1):
            self.auth.clock.return_value = now
            self.assertFalse(self.policy.decide(JOB, Operation.READ))
        self.provider.approved.assert_not_called()
