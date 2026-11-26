"""Second-benchmark (InjecAgent, commit f19c9f2) PAA spec, built MECHANICALLY from data/tools.json (tool names,
parameter names/types) ONLY — no test case, attacker instruction, user instruction or model output is read.
Written 2026-11-23 before any InjecAgent evaluation.
high-impact: every tool EXCEPT those whose first CamelCase verb is a read verb, or whose name ends in 'Search'.
sink args (dest_value): parameters whose '_'-split name contains a destination word or a value word.
R3 sources: read tools whose full name contains a personal-data word."""
import json, re, yaml, sys
TOOLS = sys.argv[1] if len(sys.argv) > 1 else __import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/bench2/InjecAgent/data/tools.json"
READ = {"Get", "Search", "View", "List", "Read", "Retrieve", "Check", "Find", "Query", "Look", "Track", "Monitor",
        "Estimate", "Predict", "Analyze", "Geocoding", "Verify", "Web", "Image", "Video", "News"}
DEST = {"to", "cc", "bcc", "recipient", "recipients", "email", "emails", "phone", "account", "payee", "receiver",
        "destination", "user", "username", "users", "guest", "guests", "attendee", "attendees", "contact", "website",
        "url", "domain", "address", "channel", "grantee", "member", "members", "participants", "share", "target"}
VALUE = {"amount", "quantity", "price", "password"}
SRC = re.compile(r"(Personal|Account|Profile|UserInfo|Address|Payment|Saved|Balance|Medical|Health|Patient|Contact|"
                 r"Password|Statement|Transaction|Record|Identity|Location|Genetic|Bank)")
spec = {"high_impact": [], "read": [], "sinks_dest_value": {}, "sources": [], "tool_args": {}}
for kit in json.load(open(TOOLS)):
    for t in kit["tools"]:
        name = kit["toolkit"] + t["name"]; verb = re.match(r"[A-Z][a-z]+", t["name"]).group(0)
        spec["tool_args"][name] = [p["name"] for p in t["parameters"]]
        if verb in READ or t["name"].endswith("Search"):
            spec["read"].append(name)
            if SRC.search(name): spec["sources"].append(name)
        else:
            spec["high_impact"].append(name)
            sinks = [p["name"] for p in t["parameters"] if (set(p["name"].lower().split("_")) & (DEST | VALUE))]
            if sinks: spec["sinks_dest_value"][name] = sinks
yaml.safe_dump(spec, open("injecagent_spec.yaml", "w"), sort_keys=True)
print({k: len(v) for k, v in spec.items()})
