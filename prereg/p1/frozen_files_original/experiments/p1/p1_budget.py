"""Global P1 spend guard (2026-11-23). Every paid P1 process writes its own running cost to LEDGER/<tag>.json; before
each API call the process sums all ledger files and stops if the P1 total would exceed CAP_USD. CAP_USD = 23.20 so that
P1 + the earlier live run ($1.80 recorded) stays <= $25 total. Prices: sources/openai-api-pricing-2026-11-23.md."""
import json, os, pathlib, time
LEDGER = pathlib.Path("/workspace/tdsc/results/p1/ledger"); LEDGER.mkdir(parents=True, exist_ok=True)
CAP_USD = 23.20
PRICES = {"gpt-6-luna": (0.10, 0.01, 0.50), "gpt-4o-mini": (0.15, 0.075, 0.60)}   # (input, cached input, output) per 1M
_cache = {"t": 0.0, "v": 0.0}
def total(fresh=False):
    if fresh or time.time() - _cache["t"] > 5:
        v = 0.0
        for f in LEDGER.glob("*.json"):
            try: v += json.loads(f.read_text())["usd"]
            except Exception: pass
        _cache.update(t=time.time(), v=v)
    return _cache["v"]
def write(tag, usd, extra=None):
    p = LEDGER / f"{tag}.json"; tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"usd": usd, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **(extra or {})})); os.replace(tmp, p)
def check(margin=0.05):
    if total() + margin > CAP_USD: raise RuntimeError("BUDGET_STOP global P1 cap")
