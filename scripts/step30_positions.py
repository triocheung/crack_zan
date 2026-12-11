"""Compare exact postings against two fixed projections of complete rendering samples."""
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = {"zampillare": ([101992], "sgorgare con impeto sangue ferita zampillava"),
           "libro": ([50662, 50663, 50664], "insieme di fogli pagina libro che contengono")}
terms = [word for _, words in SAMPLES.values() for word in words.split()]
cmd = [sys.executable, "-B", str(ROOT / "scripts/zing_dat.py"), "postings", *terms]
rows = [json.loads(line) for line in subprocess.check_output(cmd, text=True).splitlines()]
report = {}
for article, (ordinals, words) in SAMPLES.items():
    markup = json.loads((ROOT / f"exports/{article}_rendering_parsed.json").read_text("utf8"))["markup"]
    plain = re.sub(r"\{ql\}", " ", markup)
    plain = re.sub(r"\{[^}]*\}", "", plain)
    plain = "".join(c for c in unicodedata.normalize("NFD", plain.lower()) if not unicodedata.combining(c))
    tokens = [re.sub(r"[^\w,]|_", "", t).rstrip(",") for t in re.split(r"[\s/'’\-]+", plain)]
    tokens = [t for t in tokens if t]
    report[article] = {}
    for word in words.split():
        positions = [i for i, token in enumerate(tokens, 1) if token == word]
        hits = [[r["bucket"], p["content_ordinal"], p["position_value"]] for r in rows
                if r["query"] == word for p in r["postings"] or [] if p["content_ordinal"] in ordinals]
        opaque = [r["bucket"] for r in rows if r["query"] == word and r["posting_count_field"] < 0]
        report[article][word] = dict(rendered_positions=positions, hits=hits, opaque_buckets=opaque)
print(json.dumps(report, indent=2))
