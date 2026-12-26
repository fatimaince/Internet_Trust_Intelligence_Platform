"""Regression tests for the Infrastructure domain collection CLI imports."""


def test_collect_domain_cli_imports():
    """The CLI and its shared DB-backed helpers must resolve from their app services."""
    from scripts import collect_domain

    assert callable(collect_domain.main)
    assert callable(collect_domain.ensure_sources)
    assert callable(collect_domain.summarize_sources)
    assert callable(collect_domain.load_history)
