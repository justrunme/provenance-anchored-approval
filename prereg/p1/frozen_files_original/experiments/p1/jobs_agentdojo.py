"""Writes the P1 AgentDojo job lists (one CLI arg string per line) for launch_p1.sh. Phases in pre-registered order."""
SUITES = ["banking", "slack", "travel", "workspace"]; SEEDS = [20261124, 20261125, 20261126]
def jobs(model, seed, gate, extra=""):
    out = []
    for sn in SUITES:
        out.append(f"--agent openai:{model} --seed {seed} --gate {gate} --mode benign --suites {sn} --shard 0 --nshards 1 {extra}")
        out += [f"--agent openai:{model} --seed {seed} --gate {gate} --mode attack --suites {sn} --shard {k} --nshards 4 {extra}" for k in range(4)]
    return out
P = {}
P["A_pilot_4omini"] = [f"--agent openai:gpt-4o-mini --seed {SEEDS[0]} --gate none --mode attack --suites {sn} --shard {k} --nshards 2 --episodes-file /workspace/tdsc/experiments/p1/pilot200.json" for sn in SUITES for k in range(2)]
P["B_luna_3x3"] = [j for s in SEEDS for g in ("none", "tool", "paa41") for j in jobs("gpt-6-luna", s, g)]
P["D_defences_luna"] = [j for g in ("def_tool_filter", "def_spotlight", "def_repeat") for j in jobs("gpt-6-luna", SEEDS[0], g)]
P["D2_pidetector_luna"] = jobs("gpt-6-luna", SEEDS[0], "def_pidetector")
P["E_4omini_full"] = [j for g in ("none", "tool", "paa41") for j in jobs("gpt-4o-mini", SEEDS[0], g)]
for k, v in P.items():
    open(f"jobs_{k}.txt", "w").write("\n".join(v) + "\n"); print(k, len(v))
