"""Global P1 spend guard (2026-11-23). Every paid P1 process writes its own running cost to LEDGER/<tag>.json; before
each API call the process sums all ledger files and stops if the P1 total would exceed CAP_USD.
Published version: the cap (P1_CAP_USD, default 0 = no paid call) and per-model prices (PRICES_<MODEL>) come from the environment."""
import json, os, pathlib, time
LEDGER = pathlib.Path(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p1/ledger"); LEDGER.mkdir(parents=True, exist_ok=True)
CAP_USD = float(os.environ.get("P1_CAP_USD", "0"))
PRICES = {m: tuple(float(x) for x in os.environ.get("PRICES_" + m.upper().replace("-", "_").replace(".", "_"), "0,0,0").split(",")) for m in ("gpt-6-luna", "gpt-4o-mini")}   # (input, cached input, output) per 1M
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
