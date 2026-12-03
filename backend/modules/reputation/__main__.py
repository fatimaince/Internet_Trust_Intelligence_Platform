"""Reputation veri toplama - komut satırı.

Kullanım (backend/ klasöründen):
    python -m modules.reputation example.com
    python -m modules.reputation example.com 8.8.8.8 https://site.com/login
    python -m modules.reputation --file hedefler.txt
    python -m modules.reputation example.com --only openphish,urlhaus
    python -m modules.reputation example.com --assessment-id <UUID>

Her hedef için data/reputation/<collection_id>.json dosyası oluşur.
"""
from __future__ import annotations

import argparse
import logging
import sys
import uuid
from pathlib import Path

from .collector import PROVIDERS, build_providers, collect, save_json
from common.envelope import new_uuid

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

log = logging.getLogger("reputation")


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m modules.reputation",
                                description="Reputation veri toplama (ortak JSON standardı v1.0)")
    p.add_argument("targets", nargs="*", metavar="hedef", help="URL, domain ya da IP")
    p.add_argument("--file", help="Her satırında bir hedef olan metin dosyası")
    p.add_argument("--only", help=f"Virgülle ayrılmış kaynaklar: {','.join(PROVIDERS)}")
    p.add_argument("--assessment-id", help="Ortak backend'in verdiği UUID (tek hedefle kullanılır)")
    p.add_argument("--out", default="data/reputation", help="JSON dosyalarının klasörü")
    args = p.parse_args(argv)

    targets = list(args.targets)
    if args.file:
        lines = Path(args.file).read_text(encoding="utf-8").splitlines()
        targets += [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
    if not targets:
        p.error("en az bir hedef verin (ya da --file kullanın)")
    if args.assessment_id:
        if len(targets) > 1:
            p.error("--assessment-id yalnızca tek hedefle kullanılabilir")
        try:
            uuid.UUID(args.assessment_id)
        except ValueError:
            p.error("--assessment-id geçerli bir UUID olmalı")
    args.targets = targets
    args.only = [s.strip() for s in args.only.split(",") if s.strip()] if args.only else None
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        providers = build_providers(args.only)
    except ValueError as exc:
        log.error("%s", exc)
        return 1

    if not args.assessment_id:
        log.info("assessment_id verilmedi: her hedef için yerel bir UUID üretiliyor "
                 "(ortak backend aşamasında bu ID tek merkezden gelecek)")

    exit_code = 0
    print()
    for target in args.targets:
        record = collect(target, args.assessment_id or new_uuid(), providers)
        path = save_json(record, args.out)
        verdicts = ", ".join(f"{i['provider']}={i['verdict']}" for i in record["raw_data"]["indicators"])
        print(f"{record['collection_status']:8s} {target}")
        print(f"         {verdicts or '-'}")
        if record["error"]:
            print(f"         hata: {record['error']}")
        print(f"         -> {path}")
        if record["collection_status"] == "failed":
            exit_code = 2
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
