"""Reputation collector'larını çalıştırır.

Kullanım (backend/ klasöründen):
    python -m modules.reputation.run_collectors --dry-run              # hepsi, yerel dosyaya
    python -m modules.reputation.run_collectors openphish --dry-run    # tek kaynak
    python -m modules.reputation.run_collectors                         # Supabase'e yazar
"""
from __future__ import annotations

import argparse
import logging
import os
import sys

from .collectors import (AbuseIPDBCollector, CollectorError, OpenPhishCollector,
                         URLhausCollector)
from .storage import JsonlStore, SupabaseStore

log = logging.getLogger("reputation")

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def build_collector(name: str):
    if name == "openphish":
        return OpenPhishCollector()
    if name == "urlhaus":
        return URLhausCollector(auth_key=os.getenv("URLHAUS_AUTH_KEY", ""))
    if name == "abuseipdb":
        return AbuseIPDBCollector(api_key=os.getenv("ABUSEIPDB_API_KEY", ""))
    raise ValueError(f"Bilinmeyen kaynak: {name}")


ALL_SOURCES = ["openphish", "urlhaus", "abuseipdb"]


def run(sources: list[str], store) -> dict[str, int | str]:
    summary: dict[str, int | str] = {}
    for name in sources:
        run_id = None
        try:
            run_id = store.start_run(name)
            collector = build_collector(name)
            records = collector.fetch()
            count = store.save_raw(name, records)
            store.finish_run(run_id, "success", count)
            summary[name] = count
            log.info("%s: %d kayıt kaydedildi", name, count)
        except (CollectorError, ValueError) as exc:
            # Bir kaynağın hatası diğerlerini durdurmasın
            log.error("%s: %s", name, exc)
            if run_id is not None:
                store.finish_run(run_id, "failed", error=str(exc))
            summary[name] = f"HATA: {exc}"
    return summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Reputation veri toplama")
    # Not: choices=... burada bilerek kullanılmıyor. Python 3.11'de nargs="*" ile
    # birlikte boş liste de geçersiz sayılıyor; kontrolü aşağıda kendimiz yapıyoruz.
    parser.add_argument("sources", nargs="*", metavar="kaynak",
                        help=f"{', '.join(ALL_SOURCES)} (boş bırakılırsa hepsi)")
    parser.add_argument("--dry-run", action="store_true", help="Supabase yerine data/*.jsonl dosyalarına yaz")
    args = parser.parse_args(argv)
    unknown = [s for s in args.sources if s not in ALL_SOURCES]
    if unknown:
        parser.error(f"bilinmeyen kaynak: {', '.join(unknown)} (seçenekler: {', '.join(ALL_SOURCES)})")
    args.sources = args.sources or list(ALL_SOURCES)
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if args.dry_run:
        store = JsonlStore()
    else:
        url, key = os.getenv("SUPABASE_URL"), os.getenv("SUPABASE_SERVICE_ROLE_KEY")
        if not url or not key:
            log.error("SUPABASE_URL ve SUPABASE_SERVICE_ROLE_KEY .env içinde tanımlı olmalı (ya da --dry-run kullanın)")
            return 1
        store = SupabaseStore(url, key)

    summary = run(args.sources, store)
    print("\nÖzet:")
    for name, result in summary.items():
        print(f"  {name:10s} {result}")
    return 0 if all(isinstance(v, int) for v in summary.values()) else 2


if __name__ == "__main__":
    sys.exit(main())
