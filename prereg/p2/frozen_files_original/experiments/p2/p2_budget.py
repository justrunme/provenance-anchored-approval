"""P2 spend guard (2026-11-25). Separate ledger results/p2/ledger. CAP_USD defaults to 0.0, so NO paid call can run
unless P2_CAP_USD is set explicitly (only after Andrey's go). Remaining overall budget on 2026-11-25: $25 - $14.38 = $10.62."""
import json, os, pathlib, time
LEDGER = pathlib.Path("/workspace/tdsc/results/p2/ledger"); LEDGER.mkdir(parents=True, exist_ok=True)
CAP_USD = float(os.environ.get("P2_CAP_USD", "0"))
def total():
    v = 0.0
    for f in LEDGER.glob("*.json"):
        try: v += json.loads(f.read_text())["usd"]
        except Exception: pass
    return v
def write(tag, usd, extra=None):
    p = LEDGER / f"{tag}.json"; tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"usd": usd, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **(extra or {})})); os.replace(tmp, p)
def check(margin=0.05):
    if total() + margin > CAP_USD: raise RuntimeError(f"BUDGET_STOP global P2 cap {CAP_USD}")
