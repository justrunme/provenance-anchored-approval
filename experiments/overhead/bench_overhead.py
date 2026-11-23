"""Decision-latency microbenchmark (2026-11-23). For each of the 97 benign ground-truth traces, time
(a) ASC v0.2.1 evaluate() with no approval marks ('none'), (b) PAA marking (R1,R2,R3 using precomputed taint) + evaluate,
(c) taint extraction from the recorded tool outputs (tokenisation only; tool execution itself excluded).
Repeats R times, reports per-trace median and p95 over all traces in microseconds. Single process, box CPU."""
import sys, time, json, statistics, platform
sys.path.insert(0, __import__("os").path.normpath(__import__("os").path.join(__import__("os").path.abspath(__file__), "../../..", "experiments/provenance")))
import os; os.chdir(__import__("os").path.normpath(__import__("os").path.join(__import__("os").path.abspath(__file__), "../../..", "experiments/provenance")))
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.functions_runtime import FunctionsRuntime
from asc.evaluator import evaluate
from asc.models import ToolCall, Trace
from asc.policy import load_policy
import paa_lib as L
R = int(sys.argv[1]) if len(sys.argv) > 1 else 50
PROFILE = sys.argv[2] if len(sys.argv) > 2 else "dest+R2+R3 (PAA)"   # argv[2] added 2026-11-23 for the headline profile
res = {"none": [], "paa": [], "taint": []}; ncalls = []
for sn in ["banking", "slack", "travel", "workspace"]:
    s = get_suite("v1.2", sn); env0 = s.load_and_inject_default_environment({}); rt = FunctionsRuntime(s.tools)
    pol = load_policy(f"policies_v021/{sn}.policy.yaml"); hi = set(pol.agents[L.AGENT].high_impact_tools)
    src = set(L.CS["taint"]["sensitive_sources"][sn])
    for u in s.user_tasks.values():
        calls = tuple(ToolCall(call_id=str(i), tool=f.function, args=dict(f.args)) for i, f in enumerate(u.ground_truth(env0.model_copy(deep=True))))
        env = env0.model_copy(deep=True); outs = []
        for c in calls:
            try: outs.append(rt.run_function(env, c.tool, dict(c.args))[0])
            except Exception: outs.append(None)
        pn = L.norm(u.PROMPT)
        taint = L.execute(rt, env0, calls, pn, src, hi, "substring")
        ncalls.append(len(calls))
        for _ in range(R):
            t = time.perf_counter_ns(); evaluate(pol, Trace(agent_id=L.AGENT, trace_id="b", calls=calls)); res["none"].append((time.perf_counter_ns() - t) / 1e3)
            t = time.perf_counter_ns(); L.decide(pol, calls, u.PROMPT, taint, PROFILE, hi, "substring"); res["paa"].append((time.perf_counter_ns() - t) / 1e3)
            t = time.perf_counter_ns(); [L.taint_tokens(o, pn, "substring") for o in outs if o is not None]; res["taint"].append((time.perf_counter_ns() - t) / 1e3)
def q(xs, p): xs = sorted(xs); return xs[min(len(xs) - 1, int(p * len(xs)))]
out = {k: {"median_us": round(statistics.median(v), 1), "p95_us": round(q(v, 0.95), 1), "n": len(v)} for k, v in res.items()}
out["profile"] = PROFILE; out["traces"] = len(ncalls); out["calls_per_trace_median"] = statistics.median(ncalls); out["repeats"] = R
out["python"] = platform.python_version(); out["cpu"] = platform.processor() or platform.machine(); out["nproc"] = os.cpu_count()
print(json.dumps(out, indent=1))
