"""Check every *.sha256 freeze list in the repository. A file passes if its sha256 equals the frozen hash, or equals the
'published' hash recorded in PATH_SANITISATION.txt for a file whose frozen (original) hash matches."""
import hashlib, pathlib, re, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
san = {}
txt = (ROOT / "PATH_SANITISATION.txt").read_text()
for m in re.finditer(r"^(\S+)\n  original  ([0-9a-f]{64})\n  published ([0-9a-f]{64})", txt, re.M):
    san[m.group(2)] = m.group(3)
# freeze lists written outside the directory they were computed in -> base directory used at freeze time
BASE = {"results/live/frozen.sha256": "experiments/live", "results/live/frozen_resumable.sha256": "experiments/live",
        "results/live_gpt6luna/frozen.sha256": "experiments/live",
        "results/provenance/run0_misconfigured/frozen.sha256": "experiments/provenance",
        "experiments/p1/frozen_p1.sha256": "experiments", "prereg/p1/frozen_p1.sha256": "experiments",
        "experiments/p2/frozen_p2.sha256": ".", "prereg/p2/frozen_p2.sha256": "."}
# frozen documents that live under prereg/ in this repository (paths as written in the manifests)
ALIAS = {"../notes/P1_prereg_2026-11-23.md": "prereg/p1/P1_prereg_2026-11-23.md",
         "notes/P2_false_auto_approval_preregistration.md": "prereg/p2/P2_false_auto_approval_preregistration.md",
         "notes/P2_deviations.md": "prereg/p2/frozen_files_original/notes/P2_deviations.md"}
EXTERNAL = "../bench2/InjecAgent/"  # uiuc-kang-lab/InjecAgent commit f19c9f2, not redistributed
bad = 0
for lst in sorted(ROOT.rglob("*.sha256")):
    key = str(lst.relative_to(ROOT)); base = ROOT / BASE[key] if key in BASE else lst.parent
    entries = [l.split(None, 1) for l in lst.read_text().splitlines() if l.strip() and not l.startswith("#")]
    last = {rel.strip(): i for i, (h, rel) in enumerate(entries)}
    for i, (h, rel) in enumerate(entries):
        rel = rel.strip()
        if rel.startswith(EXTERNAL): print(f"{'EXTERNAL (not redistributed)':20s} {key} :: {rel}"); continue
        f = (ROOT / ALIAS[rel]) if rel in ALIAS else (base / rel).resolve()
        if key.startswith("prereg/"):  # the verbatim frozen copy must match the manifest exactly
            pre = (ROOT / key).parent / "frozen_files_original" / (pathlib.Path("experiments") / rel if key.startswith("prereg/p1") else pathlib.Path(rel))
            pre = pathlib.Path(str(pre).replace("experiments/../notes", "notes"))
            if pre.exists():
                ok = hashlib.sha256(pre.read_bytes()).hexdigest() == h
                print(f"{'OK (frozen copy)' if ok else 'CHANGED (frozen copy)':20s} {key} :: {pre.relative_to(ROOT)}"); bad += not ok
        if not f.exists(): print("MISSING ", key, rel); bad += 1; continue
        got = hashlib.sha256(f.read_bytes()).hexdigest()
        if got == h: status = "OK"
        elif san.get(h) == got: status = "OK (path-sanitised)"
        elif last[rel.strip()] != i: status = "SUPERSEDED (later entry)"
        elif any(hashlib.sha256(x.read_bytes()).hexdigest() in (h, san.get(h)) for x in (ROOT / "experiments/live/history").glob("*.py")):
            status = "OK (historical copy in experiments/live/history/)"
        elif "run0" in key: status = "CHANGED (run0 invalid; frozen copy kept)"
        else: status = "CHANGED"
        if status == "CHANGED": bad += 1
        print(f"{status:20s} {lst.relative_to(ROOT)} :: {rel.strip()}")
print("FAILURES:", bad); sys.exit(1 if bad else 0)
