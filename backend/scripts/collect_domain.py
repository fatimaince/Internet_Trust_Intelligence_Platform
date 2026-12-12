"""Gerçek DNS + Team Cymru sorgusu (internet gerekir): toplama -> temizleme -> feature -> analiz.
Kullanım (backend klasöründe):
  python -m scripts.collect_domain example.com
  python -m scripts.collect_domain example.com --save     # sonucu Supabase'e de yazar
"""
import argparse
import dataclasses
import json
import sys

from app.core.config import get_settings
from app.infrastructure.analyzers.engine import analyze
from app.infrastructure.cleaners.pipeline import clean_collection
from app.infrastructure.collectors.errors import InvalidDomainError
from app.infrastructure.collectors.service import build_collector
from app.infrastructure.features.extractor import extract_features


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("domain")
    ap.add_argument("--save", action="store_true", help="Sonucu Supabase'e kaydet")
    args = ap.parse_args()
    try:
        result = build_collector(get_settings()).collect(args.domain)
    except InvalidDomainError as exc:
        print(f"Geçersiz domain: {exc}")
        return 2

    cleaned = clean_collection(result)
    features = extract_features(cleaned)
    analysis = analyze(cleaned, features)
    out = {"cleaned": dataclasses.asdict(cleaned), "features": features.to_dict(),
           "analysis": dataclasses.asdict(analysis)}
    print(json.dumps(out, indent=2, ensure_ascii=False, default=str))

    if args.save:
        from app.database.client import get_supabase
        from app.database.collection_store import persist_collection
        from app.database.feature_store import save_features
        from app.database.finding_store import save_findings
        from app.database.repositories import AnalysisRepository

        client = get_supabase()
        analyses = AnalysisRepository(client)
        row = analyses.create(cleaned.domain, requested_by="collect_domain script")
        summary = persist_collection(client, row["id"], cleaned)
        save_features(client, row["id"], features)
        saved = save_findings(client, row["id"], analysis)
        analyses.update(row["id"], status="failed" if cleaned.dns_status == "error" else "completed")
        print(f"\nKaydedildi: analysis_id={row['id']} {summary} findings={len(saved)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
