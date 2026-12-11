"""
PhisHook CLI

    python -m phishhook serve [--port 5000]           web dashboard + REST API
    python -m phishhook scan  mail.eml [more.eml]     analyse email files
    python -m phishhook url   https://example.com     analyse a link
    python -m phishhook train [--csv data.csv ...]    (re)train the ML model
    python -m phishhook eval                           score the bundled samples/
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

COL = {"phishing": "\033[91m", "suspicious": "\033[93m", "safe": "\033[92m", "end": "\033[0m"}


def _print_report(name: str, r: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(r, indent=2)); return
    c = COL[r["verdict"]]
    print(f"\n{name}\n  {c}{r['verdict'].upper():<11}{COL['end']} score {r['score']}/100")
    for s in r["signals"]:
        if s["weight"] > 0:
            print(f"   [{s['severity']:<6}] {s['category']:<10} {s['detail']}")
    if r.get("ml", {}).get("available"):
        print(f"   ML probability: {r['ml']['probability']:.1%}   top terms: "
              + ", ".join(t["term"] for t in r["ml"]["top_terms"][:5]))


def main() -> None:
    if sys.platform == "win32":
        import os
        os.system("")          # enable ANSI colours in Windows terminals
    p = argparse.ArgumentParser(prog="phishhook")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve"); s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=5000)
    sc = sub.add_parser("scan"); sc.add_argument("files", nargs="+"); sc.add_argument("--json", action="store_true")
    u = sub.add_parser("url"); u.add_argument("urls", nargs="+"); u.add_argument("--json", action="store_true")
    t = sub.add_parser("train")
    t.add_argument("--csv", nargs="*", help="extra labelled CSV(s); columns subject/from/body or --text-col, plus label")
    t.add_argument("--text-col"); t.add_argument("--label-col", default="label")
    t.add_argument("--no-synthetic", action="store_true", help="train only on your --csv data")
    sub.add_parser("eval")
    a = p.parse_args()

    if a.cmd == "serve":
        from .webapp import main as run
        run(a.host, a.port)
    elif a.cmd == "scan":
        from .engine import PhishHook
        eng = PhishHook()
        for f in a.files:
            data = Path(f).read_bytes()
            from .parser import parse_raw_email, parse_input
            pe = parse_raw_email(data) if f.lower().endswith(".eml") else parse_input(data.decode("utf-8", "ignore"))
            _print_report(f, eng.analyze_parsed(pe).to_dict(), a.json)
    elif a.cmd == "url":
        from .engine import PhishHook
        eng = PhishHook()
        for x in a.urls:
            r = eng.analyze_url(x)
            r.setdefault("ml", {})
            _print_report(x, r, a.json)
    elif a.cmd == "train":
        import pandas as pd
        from . import dataset
        from .model import DATA_DIR, train
        frames = []
        if not a.no_synthetic:
            seed = DATA_DIR / "synthetic_seed.csv"
            if not seed.exists():
                dataset.write_csv(dataset.generate(), seed)
            frames.append(pd.read_csv(seed))
        for f in a.csv or []:
            df = pd.read_csv(f)
            if a.text_col:
                df = df.rename(columns={a.text_col: "body"})
            frames.append(df.rename(columns={a.label_col: "label"}))
        if not frames:
            sys.exit("nothing to train on")
        cols = ["subject", "from", "body", "label"]
        data = pd.concat([f.reindex(columns=cols).fillna("") for f in frames], ignore_index=True)
        holdout = pd.read_csv(DATA_DIR / "original_emails.csv") if (DATA_DIR / "original_emails.csv").exists() else None
        train(data, holdout)
    elif a.cmd == "eval":
        from .engine import PhishHook
        eng = PhishHook()
        root = Path(__file__).resolve().parent.parent / "samples"
        for f in sorted(root.glob("*.eml")):
            r = eng.analyze(f.read_text(encoding="utf-8")).to_dict()
            print(f"{f.name:<34} {COL[r['verdict']]}{r['verdict']:<11}{COL['end']} {r['score']:>3}/100")


if __name__ == "__main__":
    main()
