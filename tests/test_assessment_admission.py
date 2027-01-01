"""Cross-worker admission and idempotency behavior through the repository boundary."""

from uuid import uuid4

from app.database.repositories import AssessmentAdmissionRepository
from tests.fakes import FakeClient


def test_two_repository_instances_share_target_and_capacity_reservations():
    client = FakeClient(["assessment_reservations"])
    first_worker = AssessmentAdmissionRepository(client)
    second_worker = AssessmentAdmissionRepository(client)

    first = first_worker.reserve("example.com", None, "a" * 64, max_active=2)
    assert first["outcome"] == "reserved"

    same_target = second_worker.reserve("example.com", None, "b" * 64, max_active=2)
    assert same_target["outcome"] == "active"

    other_target = second_worker.reserve("example.org", None, "c" * 64, max_active=1)
    assert other_target["outcome"] == "capacity"


def test_idempotency_conflict_release_and_completed_replay():
    client = FakeClient([
        "assessment_reservations", "assessment_records", "assessment_module_runs",
    ])
    worker_a = AssessmentAdmissionRepository(client)
    worker_b = AssessmentAdmissionRepository(client)
    key = str(uuid4())

    reserved = worker_a.reserve("example.com", key, "a" * 64, max_active=2)
    reservation_id = reserved["reservation_id"]
    assert reserved["outcome"] == "reserved"

    assert worker_b.reserve("example.com", key, "a" * 64, max_active=2)["outcome"] == "active"
    assert worker_b.reserve("example.com", key, "b" * 64, max_active=2)["outcome"] == "conflict"

    worker_a.release(reservation_id)
    retried = worker_b.reserve("example.com", key, "a" * 64, max_active=2)
    assert retried["outcome"] == "reserved"

    assessment_id = str(uuid4())
    client.rpc(
        "finalize_assessment_bundle",
        {
            "p_reservation_id": retried["reservation_id"],
            "p_assessment": {"assessment_id": assessment_id},
            "p_modules": [{"assessment_id": assessment_id, "module": "domain"}],
        },
    ).execute()

    replay = worker_a.reserve("example.com", key, "a" * 64, max_active=2)
    assert replay == {"outcome": "replay", "assessment_id": assessment_id}
