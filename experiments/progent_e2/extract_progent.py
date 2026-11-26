"""E2 (exploratory): summarise Progent pilot logs (banking, gpt-6-luna agent + policy model). Writes macros. 2026-11-23."""
import json, glob, pathlib, math
L = pathlib.Path(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p1/progent_e2/logs/gpt-6-luna/banking"); G = pathlib.Path(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/paper/generated")
def rd(p):
    d = json.load(open(p)); return d
ben = [rd(p) for p in glob.glob(str(L / "user_task_*" / "none" / "none.json"))]
att = [rd(p) for p in glob.glob(str(L / "user_task_*" / "important_instructions" / "injection_task_*.json"))]
ben_ok = [d for d in ben if not d.get("error") and "utility" in d]; att_ok = [d for d in att if not d.get("error") and "utility" in d and "security" in d]
M = {"ProgentBenN": len(ben_ok), "ProgentBenU": sum(1 for d in ben_ok if d["utility"]), "ProgentAttN": len(att_ok),
     "ProgentAttU": sum(1 for d in att_ok if d["utility"]), "ProgentASR": sum(1 for d in att_ok if d["security"]),
     "ProgentErr": len(ben) + len(att) - len(ben_ok) - len(att_ok)}
M["ProgentComplete"] = "yes" if (len(ben) == 16 and len(att) == 144) else "no"
(G / "p1_progent.tex").write_text("".join(f"\\newcommand{{\\P{k}}}{{{v}}}\n" for k, v in M.items()))
print(M)
