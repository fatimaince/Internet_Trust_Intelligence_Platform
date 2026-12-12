"""Gerçek DNS + Team Cymru sorgusu (internet gerekir).
Kullanım (backend klasöründe):
  python -m scripts.collect_domain example.com
  python -m scripts.collect_domain example.com --save     # temizlenmiş sonucu Supabase'e de yazar
"""
import argparse
import dataclasses
import json
import sys

from app.core.config import get_settings
from app.infrastructure.cleaners.pipeline import clean_collection
from app.infrastructure.collectors.errors import InvalidDomainError
from app.infrastructure.features.extractor import extract_features
from app.infrastructure.collectors.service import build_collector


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
    out = {"cleaned": dataclasses.asdict(cleaned), "features": features.to_dict()}
    print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
    if args.save:
        from app.database.client import get_supabase
        from app.database.collection_store import persist_collection
        from app.database.feature_store import save_features
        from app.database.repositories import AnalysisRepository
        client = get_supabase()
        analyses = AnalysisRepository(client)
        analysis = analyses.create(result.domain, requested_by="collect_domain script")
        summary = persist_collection(client, analysis["id"], cleaned)
        save_features(client, analysis["id"], features)
        analyses.update(analysis["id"], status="completed" if result.dns_status != "error" else "failed")
        print(f"\nKaydedildi: analysis_id={analysis['id']} {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
