"""Aşama 0: kurulum ve uçtan uca doğrulama. Gizli değerleri ASLA yazdırmaz.

Kullanım (backend klasöründe, sanal ortam açıkken):
  python -m scripts.verify_setup                       # tüm kontroller, domain: example.com
  python -m scripts.verify_setup --domain github.com
  python -m scripts.verify_setup --skip-tests --skip-db --skip-network
Çıktının tamamını kopyalayıp paylaşabilirsiniz (anahtar/URL içermez).
"""
from __future__ import annotations

import argparse
import importlib
import os
import subprocess
import sys
import time
from pathlib import Path

OK, FAIL, SKIP, WARN = "✔", "✘", "–", "!"
results: list[tuple[str, str, str]] = []


def report(status: str, name: str, detail: str = "") -> None:
    results.append((status, name, detail))
    print(f"  {status} {name}" + (f": {detail}" if detail else ""))


def step(title: str) -> None:
    print(f"\n[{title}]")


# ------------------------------------------------------------------ 1. ortam
def check_python() -> None:
    v = sys.version_info
    if v < (3, 10):
        report(FAIL, "Python sürümü", f"{v.major}.{v.minor} — en az 3.10 gerekli (3.11+ önerilir)")
    else:
        report(OK, "Python sürümü", f"{v.major}.{v.minor}.{v.micro}")
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    report(OK if in_venv else WARN, "Sanal ortam", "açık" if in_venv else "AÇIK DEĞİL (.venv etkinleştirilmemiş olabilir)")


def check_packages() -> bool:
    ok = True
    for mod, pip in (("fastapi", "fastapi"), ("uvicorn", "uvicorn"), ("pydantic", "pydantic"),
                     ("pydantic_settings", "pydantic-settings"), ("supabase", "supabase"),
                     ("dns", "dnspython"), ("httpx", "httpx"), ("pytest", "pytest")):
        try:
            m = importlib.import_module(mod)
            report(OK, f"paket {pip}", getattr(m, "__version__", ""))
        except Exception as exc:  # noqa: BLE001
            ok = False
            report(FAIL, f"paket {pip}", f"yüklenemedi ({type(exc).__name__}) → pip install -r requirements-dev.txt")
    return ok


def read_env_value(path: Path, key: str) -> str | None:
    """Basit .env okuyucu (yalnızca KEY=VALUE satırları; tırnaklar kaldırılır). Dosya/anahtar yoksa None."""
    if not path.exists():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            if k.strip() == key:
                return v.strip().strip('"').strip("'")
    return None


def check_frontend_env(backend_key: str) -> None:
    fe = Path("..") / "frontend" / ".env"
    if not fe.exists():
        report(WARN, "frontend/.env", "yok (arayüz kullanacaksanız: copy frontend\\.env.example frontend\\.env)")
        return
    fk = read_env_value(fe, "API_KEY")
    if not fk:
        report(FAIL, "frontend/.env API_KEY", "boş → backend istekleri 401 döner")
    elif backend_key and fk != backend_key:
        report(FAIL, "frontend/.env API_KEY", "backend/.env içindeki API_KEY ile AYNI DEĞİL")
    else:
        report(OK, "frontend/.env API_KEY", "backend ile eşleşiyor")


def check_env():
    env_file = Path(".env")
    report(OK if env_file.exists() else FAIL, ".env dosyası", "var" if env_file.exists() else "yok → copy .env.example .env")
    try:
        from app.core.config import get_settings
        s = get_settings()
    except Exception as exc:  # noqa: BLE001
        report(FAIL, "Ayarlar okunamadı", f"{type(exc).__name__}: {str(exc)[:120]}")
        return None
    report(OK if s.supabase_url else FAIL, "SUPABASE_URL", "tanımlı" if s.supabase_url else "boş")
    report(OK if s.supabase_service_role_key else FAIL, "SUPABASE_SERVICE_ROLE_KEY", "tanımlı" if s.supabase_service_role_key else "boş")
    if not s.api_key:
        report(FAIL, "API_KEY", "boş: API tüm istekleri reddeder (fail-closed) → python -c \"import secrets; print(secrets.token_urlsafe(32))\"")
    elif len(s.api_key) < 16:
        report(WARN, "API_KEY", "tanımlı ama çok kısa (en az 16 karakter önerilir)")
    else:
        report(OK, "API_KEY", "tanımlı")
    check_frontend_env(s.api_key)
    if s.supabase_url and not s.supabase_url.startswith("https://"):
        report(WARN, "SUPABASE_URL biçimi", "https:// ile başlamıyor")
    return s


# ------------------------------------------------------------------ 2. veritabanı
def check_db(settings) -> None:
    if settings is None or not settings.supabase_configured:
        report(SKIP, "Veritabanı", "Supabase yapılandırılmamış")
        return
    try:
        from app.database.client import get_supabase
        from app.database.health import check_database
        from app.database.repositories import EvidenceSourceRepository
        client = get_supabase()
        rep = check_database(client)
    except Exception as exc:  # noqa: BLE001
        report(FAIL, "Supabase bağlantısı", f"{type(exc).__name__}: {str(exc)[:160]}")
        return
    bad = {t: s for t, s in rep["tables"].items() if s != "ok"}
    if bad:
        report(FAIL, "Tablolar", f"{len(bad)} tablo eksik/erişilemiyor: {sorted(bad)} → database/all_migrations.sql çalıştırın")
        return
    report(OK, "Tablolar", f"{len(rep['tables'])} tablonun hepsi erişilebilir")
    codes = {x["code"] for x in EvidenceSourceRepository(client).list_all()}
    missing = {"dns", "team_cymru_dns", "analysis_history", "http_observation"} - codes
    report(OK if not missing else FAIL, "Kaynak kayıtları", "tamam" if not missing else f"eksik: {sorted(missing)} → ilgili seed migration'ları")
    try:   # 007-015 kolonları ve Behavior risk şeması
        client.table("analyses").select("data_quality,confidence_level,assessment_status,score_breakdown,module").limit(1).execute()
        client.table("findings").select("category,details,rule_version").limit(1).execute()
        client.table("asn_records").select("origin_asns,asn_class,flags,missing_fields").limit(1).execute()
        client.table("behavior_results").select("risk_score,risk_contributions,score_model_version").limit(1).execute()
        client.table("assessment_records").select("trust_status,trust_risk_score,trust_score,trust_confidence_score").limit(1).execute()
        client.table("assessment_module_runs").select("module_run_id,analysis_id,collection_ids,execution_status").limit(1).execute()
        client.table("assessment_reservations").select("reservation_id,target_host,state,lease_until").limit(1).execute()
        client.table("reputation_results").select("analysis_id,assessment_id,collection_id,risk_score,confidence_score").limit(1).execute()
        client.table("collection_envelopes").select("collection_id,assessment_id,module,target_host,collection_status,raw_data").limit(1).execute()
        # Calling renew on a non-existent UUID is read-only and proves migration 018's
        # RPC is installed; a missing function fails this setup check immediately.
        renewed = client.rpc(
            "renew_assessment_admission",
            {
                "p_reservation_id": "00000000-0000-4000-8000-000000000000",
                "p_lease_seconds": 900,
            },
        ).execute().data
        if renewed is not False:
            raise RuntimeError("Unexpected lease-renewal result for unknown reservation")
        report(OK, "Migration 007–019 şema ve RPC", "mevcut")
    except Exception as exc:  # noqa: BLE001
        report(FAIL, "Migration 007–019 şema ve RPC", f"eksik olabilir ({type(exc).__name__}) → eksik migration'ları sırayla uygulayın")


# ------------------------------------------------------------------ 3. ağ + uçtan uca
def pipeline_summary(collector, domain: str) -> dict:
    """Toplama → temizleme → feature → analiz → skor → kanıt. Ağ/DB dışı mantık burada (test edilebilir)."""
    from modules.infrastructure.analyzers.engine import analyze
    from modules.infrastructure.cleaners.pipeline import clean_collection
    from modules.infrastructure.evidence.builder import build_evidence
    from modules.infrastructure.features.extractor import extract_features
    from modules.infrastructure.scoring.engine import score_infrastructure

    t0 = time.perf_counter()
    cleaned = clean_collection(collector.collect(domain))
    features = extract_features(cleaned)
    analysis = analyze(cleaned, features, history=[])
    scores = score_infrastructure(cleaned, features, analysis)
    evidence = build_evidence(cleaned, analysis)
    return {"cleaned": cleaned, "features": features, "analysis": analysis, "scores": scores, "evidence": evidence,
            "seconds": round(time.perf_counter() - t0, 2)}


def check_network_and_pipeline(settings, domain: str) -> None:
    try:
        from modules.infrastructure.collectors.service import build_collector
        from app.core.config import Settings
        collector = build_collector(settings or Settings())
    except Exception as exc:  # noqa: BLE001
        report(FAIL, "Toplayıcı oluşturulamadı", f"{type(exc).__name__}: {str(exc)[:120]}")
        return
    try:
        r = pipeline_summary(collector, domain)
    except Exception as exc:  # noqa: BLE001
        report(FAIL, f"Boru hattı ({domain})", f"{type(exc).__name__}: {str(exc)[:160]}")
        return
    c, f, a, s, ev = r["cleaned"], r["features"], r["analysis"], r["scores"], r["evidence"]
    report(OK if c.dns_status == "resolved" else WARN, "DNS (A/AAAA)",
           f"durum={c.dns_status}, {f.ip.count_v4} IPv4, {f.ip.count_v6} IPv6")
    if c.dns_status == "resolved":
        ok_n, total = f.asn.lookup_ok_count, f.ip.count_total
        st = OK if f.asn.lookup_error_count == 0 and ok_n > 0 else WARN
        hint = "" if st == OK else " → DNS TXT sorguları engelleniyor olabilir: .env'de DNS_NAMESERVERS=1.1.1.1,8.8.8.8 deneyin"
        report(st, "Team Cymru ASN", f"{ok_n}/{total} IP için ASN alındı, {f.asn.lookup_error_count} hata{hint}")
        if f.asn.unique_asn_count:
            report(OK, "ASN/prefix", f"{f.asn.unique_asn_count} ASN ({', '.join(f.asn.as_names[:3]) or '?'}), {f.asn.unique_prefix_count} prefix")
    elif c.dns_status in ("nxdomain", "no_addresses"):
        report(WARN, "Not", "domain çözülmedi; farklı bir domain deneyin (--domain)")
    report(OK, "Temizleme", f"geçerli IP {c.quality.ips_valid}/{c.quality.ips_received}, sorun {c.quality.cleaning_issues}")
    report(OK, "Analiz", f"{len(a.findings)} bulgu: " + ", ".join(sorted({x.code for x in a.findings}))[:200])
    risk = "değerlendirilemedi" if s.risk.score is None else f"{s.risk.score:g} ({s.risk.level})"
    report(OK, "Skorlar", f"Risk {risk}; Güven {s.confidence.score:g} ({s.confidence.level}); durum={s.risk.assessment_status}")
    missing = [x.code for x in a.findings if not any(e.finding_code == x.code for e in ev)]
    report(OK if not missing else FAIL, "Kanıt", f"{len(ev)} kanıt" + (f"; kanıtsız bulgu: {missing}" if missing else ", her bulgunun kanıtı var"))
    report(OK, "Süre", f"{r['seconds']} sn")


def run_tests() -> None:
    # Doğrulama betiği backend/ altından çalışsa da testleri repository kökünden
    # ve hem eski hem yeni test dizinlerini kapsayacak şekilde başlat.
    repo_root = Path(__file__).resolve().parents[2]
    test_paths = [str(repo_root / "tests"), str(repo_root / "backend" / "tests")]
    command = [sys.executable, "-m", "pytest", "-q", "-x", "--no-header", "-p", "no:cacheprovider",
               "-o", "asyncio_default_fixture_loop_scope=function", *test_paths]
    try:
        p = subprocess.run(command, cwd=repo_root, capture_output=True, text=True, timeout=300)
    except Exception as exc:  # noqa: BLE001
        report(FAIL, "pytest", f"çalıştırılamadı ({type(exc).__name__})")
        return
    tail = [ln for ln in (p.stdout + p.stderr).strip().splitlines() if ln.strip()][-3:]
    report(OK if p.returncode == 0 else FAIL, "pytest", " | ".join(tail)[:300])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", default="example.com")
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--skip-db", action="store_true")
    ap.add_argument("--skip-network", action="store_true")
    args = ap.parse_args()
    os.chdir(Path(__file__).resolve().parents[1])
    sys.path.insert(0, os.getcwd())

    print("Internet Trust Intelligence — Infrastructure modülü doğrulaması")
    step("1. Ortam")
    check_python()
    pk = check_packages()
    step("2. Yapılandırma")
    settings = check_env() if pk else None
    if not pk:
        report(SKIP, "Yapılandırma", "paketler eksik olduğu için atlandı")
    step("3. Veritabanı")
    if args.skip_db or not pk:
        report(SKIP, "Veritabanı", "atlandı")
    else:
        check_db(settings)
    step("4. Ağ ve uçtan uca boru hattı")
    if args.skip_network or not pk:
        report(SKIP, "Boru hattı", "atlandı")
    else:
        check_network_and_pipeline(settings, args.domain)
    step("5. Testler")
    if args.skip_tests or not pk:
        report(SKIP, "pytest", "atlandı")
    else:
        run_tests()

    fails = [r for r in results if r[0] == FAIL]
    warns = [r for r in results if r[0] == WARN]
    print(f"\nÖZET: {sum(r[0] == OK for r in results)} başarılı, {len(warns)} uyarı, {len(fails)} hata, "
          f"{sum(r[0] == SKIP for r in results)} atlandı")
    for _, name, detail in fails:
        print(f"  HATA → {name}: {detail}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
