#!/usr/bin/env python3
"""Run a bounded live Infrastructure API test with capacity-aware retries.

Usage: python scripts/live_infrastructure_test.py --limit 1000 --workers 5
API_KEY is read from the environment or backend/.env. Never print the key.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import csv
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path


def read_api_key(repo_root: Path) -> str:
    value = os.getenv("API_KEY", "")
    if value:
        return value
    env_file = repo_root / "backend" / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("API_KEY="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError("API_KEY bulunamadı; backend/.env veya ortam değişkenini kontrol edin.")


def request_json(url: str, key: str, method: str = "GET", payload=None, timeout: int = 35):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "X-API-Key": key, "Accept": "application/json", "Content-Type": "application/json",
        "User-Agent": "Infrastructure-Live-Test/1.1",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
            return response.status, json.loads(raw) if raw else {}, None
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = {"message": raw[:500]}
        return exc.code, body, exc.headers.get("Retry-After")
    except Exception as exc:
        return 0, {"message": f"{type(exc).__name__}: {exc}"}, None


def post_analysis(base: str, key: str, domain: str, attempts: int = 5):
    """Retry only capacity-rejected POSTs, honoring the API's Retry-After header."""
    for attempt in range(attempts):
        status, body, retry_after = request_json(
            base + "/api/infrastructure/analyze", key, "POST", {"domain": domain}, timeout=40
        )
        if status != 429 or attempt == attempts - 1:
            return status, body
        try:
            delay = float(retry_after) if retry_after else min(2 ** attempt, 30)
        except ValueError:
            delay = min(2 ** attempt, 30)
        time.sleep(max(1.0, min(delay, 60.0)))
    raise RuntimeError("unreachable")


def get_json(base: str, path: str, key: str):
    status, body, _ = request_json(base + path, key)
    if status != 200:
        raise RuntimeError(f"HTTP {status}: {body}")
    return body


def test_domain(domain: str, base: str, key: str, poll_timeout: int):
    row = {"domain": domain, "status": "request_error", "analysis_id": "",
           "risk_score": None, "risk_level": "", "confidence_score": None,
           "findings": 0, "evidence": 0, "network_ips": 0, "asn_ok": 0,
           "module_result_ok": False, "error": ""}
    try:
        status, accepted = post_analysis(base, key, domain)
        if status != 202:
            row["error"] = f"POST HTTP {status}: {accepted}"
            return row
        aid = accepted.get("analysis_id", "")
        row["analysis_id"] = aid
        if not aid:
            row["error"] = f"analysis_id eksik: {accepted}"
            return row

        deadline = time.monotonic() + poll_timeout
        while time.monotonic() < deadline:
            status, analysis, _ = request_json(
                f"{base}/api/infrastructure/analyses/{aid}?include=breakdown,features", key
            )
            if status == 429:
                time.sleep(2)
                continue
            if status != 200:
                row["error"] = f"GET analysis HTTP {status}: {analysis}"
                return row
            if analysis.get("status") in ("completed", "failed"):
                break
            time.sleep(2)
        else:
            row["status"] = "poll_timeout"
            row["error"] = f"{poll_timeout}s içinde terminal durum oluşmadı"
            return row

        row["status"] = analysis.get("status", "unknown")
        row["risk_score"] = (analysis.get("risk") or {}).get("score")
        row["risk_level"] = (analysis.get("risk") or {}).get("level", "")
        row["confidence_score"] = (analysis.get("confidence") or {}).get("score")
        row["error"] = analysis.get("error_message") or ""
        if row["status"] != "completed":
            return row

        for suffix, name in (("findings", "findings"), ("evidence", "evidence"),
                             ("network", "network"), ("module-result", "module_result")):
            try:
                obj = get_json(base, f"/api/infrastructure/analyses/{aid}/{suffix}", key)
                if name == "findings":
                    row["findings"] = len(obj) if isinstance(obj, list) else 0
                elif name == "evidence":
                    row["evidence"] = len(obj.get("items", []))
                elif name == "network":
                    ips = obj if isinstance(obj, list) else []
                    row["network_ips"] = len(ips)
                    row["asn_ok"] = sum(
                        1 for item in ips if (item.get("asn") or {}).get("lookup_status") == "ok"
                    )
                else:
                    row["module_result_ok"] = isinstance(obj, dict) and bool(obj)
            except Exception as exc:
                row["error"] = (row["error"] + " | " if row["error"] else "") + f"{name}: {exc}"
        return row
    except Exception as exc:
        row["error"] = f"{type(exc).__name__}: {exc}"
        return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--domains-file", required=True, help="Satır başına bir domain içeren dosya")
    parser.add_argument("--limit", type=int, default=1000)
    parser.add_argument("--workers", type=int, default=5)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--poll-timeout", type=int, default=240)
    args = parser.parse_args()
    if not 1 <= args.limit <= 5000 or not 1 <= args.workers <= 5:
        parser.error("--limit 1-5000, --workers 1-5 aralığında olmalı")
    root = Path(__file__).resolve().parents[1]
    key = read_api_key(root)
    domains = [x.strip().lower().rstrip(".") for x in Path(args.domains_file).read_text().splitlines()
               if x.strip() and "." in x][:args.limit]
    base = args.base_url.rstrip("/")
    status, _, _ = request_json(base + "/openapi.json", key, timeout=15)
    if status != 200:
        raise SystemExit(f"Backend erişilemiyor: HTTP {status}")
    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        jobs = [pool.submit(test_domain, d, base, key, args.poll_timeout) for d in domains]
        for future in concurrent.futures.as_completed(jobs):
            rows.append(future.result())
    rows.sort(key=lambda x: x["domain"])
    stamp = time.strftime("%Y%m%d-%H%M%S")
    csv_path = root / f"infrastructure-live-results-{stamp}.csv"
    json_path = root / f"infrastructure-live-results-{stamp}.json"
    with csv_path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]) if rows else [])
        if rows:
            writer.writeheader()
            writer.writerows(rows)
    scored = [r for r in rows if r["risk_score"] is not None]
    summary = {
        "requested": args.limit, "tested": len(rows),
        "completed": sum(r["status"] == "completed" for r in rows),
        "failed": sum(r["status"] == "failed" for r in rows),
        "request_or_poll_errors": sum(r["status"] not in ("completed", "failed") for r in rows),
        "with_risk_score": len(scored),
        "without_risk_score": len(rows) - len(scored),
        "zero_risk_score": sum(float(r["risk_score"]) == 0 for r in scored),
        "nonzero_risk_score": sum(float(r["risk_score"]) > 0 for r in scored),
        "with_confidence_score": sum(r["confidence_score"] is not None for r in rows),
        "with_network_ips": sum(r["network_ips"] > 0 for r in rows),
        "with_asn_success": sum(r["asn_ok"] > 0 for r in rows),
        "module_result_read_success": sum(r["module_result_ok"] for r in rows),
        "csv_report": csv_path.name,
    }
    json_path.write_text(json.dumps({"summary": summary, "results": rows}, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
