from uuid import uuid4

import pytest

from app.database.collection_envelope_repository import CollectionEnvelopeRepository
from common.envelope import CollectionEnvelope, empty_raw_data
from tests.fakes import FakeClient


def _envelope(assessment_id=None):
    return CollectionEnvelope(
        assessment_id=str(assessment_id or uuid4()),
        module="infrastructure",
        target="example.com",
        sources=["dns", "cymru"],
        collection_status="partial",
        raw_data=empty_raw_data("infrastructure"),
    )


def test_save_and_load_envelope_round_trip_from_database():
    client = FakeClient(["collection_envelopes"])
    repository = CollectionEnvelopeRepository(client)
    first, second = _envelope(), _envelope()

    saved = repository.save_many((first, second))
    loaded = repository.get_many((second.collection_id, first.collection_id))

    assert saved == (first, second)
    assert loaded == (second, first)
    assert len(client.store["collection_envelopes"]) == 2


def test_load_rejects_missing_envelope_instead_of_silently_dropping_it():
    repository = CollectionEnvelopeRepository(FakeClient(["collection_envelopes"]))

    with pytest.raises(LookupError, match="not found"):
        repository.get_many((str(uuid4()),))


def test_load_rejects_non_infrastructure_envelope():
    client = FakeClient(["collection_envelopes"])
    record = _envelope().model_dump()
    record["module"] = "domain"
    client.store["collection_envelopes"].append(record)

    with pytest.raises(ValueError, match="Non-Infrastructure"):
        CollectionEnvelopeRepository(client).get_many((record["collection_id"],))


def test_save_validates_shared_envelope_contract():
    repository = CollectionEnvelopeRepository(FakeClient(["collection_envelopes"]))
    record = _envelope().model_dump()
    record["collection_status"] = "unknown"

    with pytest.raises(ValueError):
        repository.save(record)



def test_save_many_rejects_duplicate_collection_ids():
    repository = CollectionEnvelopeRepository(FakeClient(["collection_envelopes"]))
    envelope = _envelope()

    with pytest.raises(ValueError, match="Duplicate"):
        repository.save_many((envelope, envelope))


def test_batch_read_empty_input_does_not_query_database():
    repository = CollectionEnvelopeRepository(FakeClient(["collection_envelopes"]))

    assert repository.get_many(()) == ()
