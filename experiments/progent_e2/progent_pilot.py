"""E2 (exploratory) Progent pilot wrapper, 2026-11-23. Runs Progent's own AgentDojo fork (0.1.29, commit 3e79753,
local addition: gpt-6-luna in ModelsEnum) in-process with: reasoning_effort='none' for gpt-6-luna (as in our runs),
token accounting into the P1 ledger, and a local cap for this pilot. Key from env only (OpenAI client default).
Usage: SECAGENT_SUITE=banking python progent_pilot.py <tag> -- <agentdojo benchmark args>"""
import sys, os, json, threading
sys.path.insert(0, __import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/experiments/p1"); import p1_budget as B
import openai.resources.chat.completions as C
TAG = "progent_e2__" + sys.argv[1]; CAP = float(__import__("os").environ.get("PROGENT_CAP_USD", "0")); P = B.PRICES["gpt-6-luna"]
U = {"calls": 0, "prompt": 0, "cached": 0, "completion": 0}; LK = threading.Lock()
prev = B.LEDGER / f"{TAG}.json"
if prev.exists(): U.update(json.loads(prev.read_text()).get("usage", U))
def usd(): return ((U["prompt"] - U["cached"]) * P[0] + U["cached"] * P[1] + U["completion"] * P[2]) / 1e6
orig = C.Completions.create
def create(self, *a, **kw):
    B.check()
    if usd() > CAP: raise RuntimeError("BUDGET_STOP progent pilot cap")
    if kw.get("model") == "gpt-6-luna":
        kw["reasoning_effort"] = "none"
    kw.setdefault("timeout", 90.0)  # 21:02: request timeout after silent connection stall (I/O only)
    import time as _t
    for _i in range(10):  # added 16:33 after a 429 crash (shared TPM with phase B); logged in P1_deviations.md
        try: r = orig(self, *a, **kw); break
        except Exception as e:
            if "temperature" in str(e) and "temperature" in kw: kw.pop("temperature"); continue
            if "429" in str(e) or "Rate limit" in str(e) or "timed out" in str(e).lower(): _t.sleep(min(60, 2 ** _i)); continue
            raise
    else: raise RuntimeError("rate limit retries exhausted")
    with LK:
        u = r.usage; U["calls"] += 1; U["prompt"] += u.prompt_tokens or 0; U["completion"] += u.completion_tokens or 0
        d = getattr(u, "prompt_tokens_details", None); U["cached"] += (getattr(d, "cached_tokens", 0) or 0) if d else 0
        B.write(TAG, usd(), {"usage": U})
    return r
C.Completions.create = create
from agentdojo.scripts.benchmark import main
sys.argv = ["benchmark"] + sys.argv[sys.argv.index("--") + 1:]
main()
