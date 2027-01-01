from pathlib import Path


def test_combined_migration_file_matches_all_numbered_migrations():
    root = Path(__file__).resolve().parents[2] / "database"
    migrations = sorted((root / "migrations").glob("[0-9][0-9][0-9]_*.sql"))
    expected = "".join(path.read_text(encoding="utf-8") for path in migrations)
    actual = (root / "all_migrations.sql").read_text(encoding="utf-8")

    assert len(migrations) == 20
    assert actual == expected


def test_assessment_admission_migration_contains_complete_single_function_definitions():
    root = Path(__file__).resolve().parents[2] / "database"
    sql = (root / "migrations" / "018_assessment_admission.sql").read_text(encoding="utf-8")

    expected_functions = (
        "reserve_assessment_admission",
        "renew_assessment_admission",
        "finalize_assessment_bundle",
        "release_assessment_admission",
    )
    for name in expected_functions:
        assert sql.count(f"create or replace function public.{name}(") == 1

    assert sql.count("$function$") == 8
    assert "or p_fingerprint !~ '^[0-9a-f]{64}$'" in sql
    assert "or p_max_active not between 1 and 64" in sql
    assert "or p_lease_seconds not between 60 and 7200" in sql
    assert sql.rstrip().endswith("to service_role;")
    assert sql.count("-- 018:") == 1
