from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.database.repositories import AssessmentAdmissionRepository
from tests.fakes import FakeClient


def test_active_lease_can_be_renewed_and_expired_lease_cannot_be_revived():
    client = FakeClient(["assessment_reservations"])
    repository = AssessmentAdmissionRepository(client)
    reserved = repository.reserve(
        "example.com", None, "a" * 64, max_active=2, lease_seconds=60,
    )
    reservation_id = reserved["reservation_id"]
    original = client.store["assessment_reservations"][0]["lease_until"]

    assert repository.renew(reservation_id, lease_seconds=900) is True
    renewed = client.store["assessment_reservations"][0]["lease_until"]
    assert renewed > original

    client.store["assessment_reservations"][0]["lease_until"] = (
        datetime.now(timezone.utc) - timedelta(seconds=1)
    )
    assert repository.renew(reservation_id, lease_seconds=900) is False


def test_renewal_rejects_unknown_reservation():
    client = FakeClient(["assessment_reservations"])
    repository = AssessmentAdmissionRepository(client)
    assert repository.renew(str(uuid4()), lease_seconds=900) is False
