from pathlib import Path


def test_combined_migration_file_matches_all_numbered_migrations():
    root = Path(__file__).resolve().parents[2] / "database"
    migrations = sorted((root / "migrations").glob("[0-9][0-9][0-9]_*.sql"))
    expected = "".join(path.read_text(encoding="utf-8") for path in migrations)
    actual = (root / "all_migrations.sql").read_text(encoding="utf-8")

    assert len(migrations) == 17
    assert actual == expected
