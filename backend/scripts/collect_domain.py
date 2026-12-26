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
from modules.infrastructure.analyzers.engine import analyze
from modules.infrastructure.cleaners.pipeline import clean_collection
from modules.infrastructure.collectors.errors import InvalidDomainError
from modules.infrastructure.collectors.service import build_collector
from modules.infrastructure.evidence.builder import build_evidence
from modules.infrastructure.evidence.sources import summarize_sources
from modules.infrastructure.features.extractor import extract_features
from modules.infrastructure.scoring.engine import score_infrastructure


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("domain")
    ap.add_argument("--save", action="store_true", help="Sonucu Supabase'e kaydet")
    ap.add_argument("--no-history", action="store_true", help="Geçmiş analizlerle karşılaştırmayı (anomali) atla")
    args = ap.parse_args()
    try:
        result = build_collector(get_settings()).collect(args.domain)
    except InvalidDomainError as exc:
        print(f"Geçersiz domain: {exc}")
        return 2

    cleaned = clean_collection(result)
    features = extract_features(cleaned)
    settings = get_settings()
    history = None                                   # None: anomali adımı yok
    if settings.supabase_configured and not args.no_history:
        try:
            from app.database.client import get_supabase
            from modules.infrastructure.analyzers.config import AnalyzerConfig
            from modules.infrastructure.anomaly.history import load_history
            history = load_history(get_supabase(), cleaned.domain, limit=AnalyzerConfig().history_limit)
        except Exception as exc:  # noqa: BLE001 - geçmiş okunamazsa anomali adımı atlanır
            print(f"UYARI: Geçmiş analizler okunamadı, anomali adımı atlandı: {type(exc).__name__}: {exc}", file=sys.stderr)
    analysis = analyze(cleaned, features, history=history)
    scores = score_infrastructure(cleaned, features, analysis)
    evidence = build_evidence(cleaned, analysis)
    rows = [e.to_row() for e in evidence]
    out = {"cleaned": dataclasses.asdict(cleaned), "features": features.to_dict(),
           "analysis": dataclasses.asdict(analysis), "scores": scores.to_dict(),
           "evidence": rows, "source_summary": summarize_sources(rows)}
    print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
    print("\n" + scores.summary)

    if args.save:
        from app.database.client import get_supabase
        from app.database.collection_store import persist_collection
        from app.database.feature_store import save_features
        from app.database.evidence_store import save_evidence
        from app.database.finding_store import save_findings
        from app.database.score_store import save_scores
        from app.database.repositories import AnalysisRepository
        from modules.infrastructure.evidence.sources import ensure_sources

        client = get_supabase()
        ensure_sources(client)                       # kaynak kayıt defterini garanti altına al
        analyses = AnalysisRepository(client)
        row = analyses.create(cleaned.domain, requested_by="collect_domain script")
        summary = persist_collection(client, row["id"], cleaned)
        save_features(client, row["id"], features)
        saved = save_findings(client, row["id"], analysis)
        n_evidence = save_evidence(client, row["id"], evidence, saved)
        save_scores(client, row["id"], scores)
        analyses.update(row["id"], status="failed" if cleaned.dns_status == "error" else "completed")
        print(f"\nKaydedildi: analysis_id={row['id']} {summary} findings={len(saved)} evidence={n_evidence}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
