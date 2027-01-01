"""Kullanım (backend klasöründe): python -m scripts.check_db
Supabase bağlantısını ve migration'ların uygulanıp uygulanmadığını kontrol eder."""
import sys

from app.core.config import get_settings
from app.database.client import DatabaseNotConfiguredError, get_supabase
from app.database.health import check_database
from app.database.repositories import EvidenceSourceRepository


def main() -> int:
    if not get_settings().supabase_configured:
        print("HATA: SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY backend/.env içinde tanımlı değil.")
        return 2
    try:
        client = get_supabase()
    except DatabaseNotConfiguredError as exc:
        print(f"HATA: {exc}")
        return 2
    report = check_database(client)
    for table, status in report["tables"].items():
        print(f"  {'✔' if status == 'ok' else '✘'} {table}: {status}")
    if report["ok"]:
        codes = [s["code"] for s in EvidenceSourceRepository(client).list_all()]
        print(f"\nBağlantı ve şema TAMAM. Kayıtlı kaynaklar: {codes}")
        missing = {"dns", "team_cymru_dns", "analysis_history", "http_observation"} - set(codes)
        if missing:
            print(f"UYARI: Eksik kaynak(lar): {sorted(missing)} -> migration 006/008'i çalıştırın.")
            return 1
        return 0
    print("\nŞema eksik: database/migrations dosyalarını sırayla çalıştırdığınızdan emin olun.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
