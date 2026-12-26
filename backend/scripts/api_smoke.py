"""Çalışan sunucuya karşı API duman testi.
1) Bir terminalde:  uvicorn app.main:app --port 8000
2) Diğerinde (backend klasörü, sanal ortam açık):  python -m scripts.api_smoke --domain github.com
API anahtarı backend/.env içindeki API_KEY'den okunur ve ekrana YAZDIRILMAZ."""
import argparse
import sys
import time

import httpx

from app.core.config import get_settings


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://localhost:8000")
    ap.add_argument("--domain", default="example.com")
    ap.add_argument("--timeout", type=int, default=90)
    args = ap.parse_args()
    key = get_settings().api_key
    if not key:
        print("HATA: backend/.env içinde API_KEY tanımlı değil.")
        return 2
    h, base = {"X-API-Key": key}, args.base_url.rstrip("/") + "/api/infrastructure"
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= bool(cond)
        print(f"  {'✔' if cond else '✘'} {name}" + (f": {detail}" if detail else ""))

    with httpx.Client(timeout=30) as c:
        try:
            r = c.get(args.base_url + "/health")
        except httpx.HTTPError as exc:
            print(f"HATA: sunucuya ulaşılamadı ({type(exc).__name__}). 'uvicorn app.main:app --port 8000' çalışıyor mu?")
            return 2
        check("GET /health", r.status_code == 200)
        check("Anahtarsız istek reddedilir", c.get(base + "/analyses").status_code == 401)
        check("Geçersiz domain 422", c.post(base + "/analyze", json={"domain": "http://x.com"}, headers=h).status_code == 422)
        r = c.post(base + "/analyze", json={"domain": args.domain}, headers=h)
        check("POST /analyze → 202", r.status_code == 202, r.text[:120] if r.status_code != 202 else f"reused={r.json()['reused']}")
        if r.status_code != 202:
            return 1
        aid = r.json()["analysis_id"]
        deadline, view = time.time() + args.timeout, {}
        while time.time() < deadline:
            view = c.get(f"{base}/analyses/{aid}", headers=h).json()
            if view.get("status") in ("completed", "failed"):
                break
            time.sleep(1.5)
        check("Analiz bitti", view.get("status") in ("completed", "failed"), f"status={view.get('status')}")
        if view.get("error_message"):
            print(f"    mesaj: {view['error_message']}")
        print(f"    Risk: {view.get('risk')}  Güven: {view.get('confidence')}")
        f = c.get(f"{base}/analyses/{aid}/findings", headers=h)
        check("GET /findings", f.status_code == 200, f"{len(f.json())} bulgu")
        e = c.get(f"{base}/analyses/{aid}/evidence", headers=h)
        check("GET /evidence", e.status_code == 200, f"{len(e.json().get('items', []))} kanıt")
        n = c.get(f"{base}/analyses/{aid}/network", headers=h)
        check("GET /network", n.status_code == 200, f"{len(n.json())} IP")
        m = c.get(f"{base}/analyses/{aid}/module-result", headers=h)
        check("GET /module-result", m.status_code == 200)
        check("Geçmiş listesi", c.get(f"{base}/analyses?domain={args.domain}", headers=h).status_code == 200)
    print("\nSONUÇ:", "TAMAM" if ok else "HATA VAR")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
