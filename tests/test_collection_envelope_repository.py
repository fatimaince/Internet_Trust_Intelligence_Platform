from uuid import uuid4

import pytest

from app.database.collection_envelopes import CollectionEnvelopeRepository
from common.envelope import CollectionEnvelope, empty_raw_data
from tests.fakes import FakeClient


def _record(*, target="example.com", status="success", raw_data=None):
    payload = empty_raw_data("infrastructure")
    payload.update(raw_data or {})
    return CollectionEnvelope(
        assessment_id=str(uuid4()),
        module="infrastructure",
        target=target,
        sources=["dns", "cymru"],
        collection_status=status,
        raw_data=payload,
    )


def test_collection_envelopes_round_trip_in_requested_order():
    client = FakeClient(["collection_envelopes"])
    repository = CollectionEnvelopeRepository(client)
    first = _record(raw_data={"ip_address": "203.0.113.10", "asn": "AS64500"})
    second = _record(target="second.example", status="partial")

    ids = repository.add_many([first, second])
    loaded = repository.get_many((ids[1], ids[0]))

    assert [item.collection_id for item in loaded] == [second.collection_id, first.collection_id]
    assert loaded[0].assessment_id == second.assessment_id
    assert loaded[0].target == "second.example"
    assert loaded[1].raw_data["ip_address"] == "203.0.113.10"
    assert loaded[1].raw_data["asn"] == "AS64500"
    assert loaded[1].collection_status == "success"


def test_repository_rejects_non_infrastructure_envelope():
    record = CollectionEnvelope(
        assessment_id=str(uuid4()),
        module="behavior",
        target="https://example.com/path",
        sources=["http_observation"],
        collection_status="success",
        raw_data={},
    )
    repository = CollectionEnvelopeRepository(FakeClient(["collection_envelopes"]))

    with pytest.raises(ValueError, match="Only Infrastructure"):
        repository.add_many([record])


@pytest.mark.parametrize("target", ["https://example.com/path", "example.com/path", "Example.com", "example.com?q=x"])
def test_repository_rejects_non_normalized_or_url_targets(target):
    repository = CollectionEnvelopeRepository(FakeClient(["collection_envelopes"]))

    with pytest.raises(ValueError, match="normalized host"):
        repository.add_many([_record(target=target)])


def test_repository_rejects_unapproved_raw_data_fields():
    repository = CollectionEnvelopeRepository(FakeClient(["collection_envelopes"]))
    record = _record(raw_data={"provider_response": {"secret": "not allowed"}})

    with pytest.raises(ValueError, match="Unsupported Infrastructure"):
        repository.add_many([record])


def test_repository_rejects_missing_collection_id():
    repository = CollectionEnvelopeRepository(FakeClient(["collection_envelopes"]))
    collection_id = str(uuid4())

    with pytest.raises(LookupError, match="not found"):
        repository.get_many((collection_id,))
