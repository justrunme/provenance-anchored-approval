"""Estimate live-run token volume WITHOUT any API call: replay scripted agents through the same pipeline and measure
the size of every request the OpenAI element would send (messages + tool schemas, serialized as the client would).
tokens ~= chars/4 (rough rule of thumb; stated as an assumption). Written 2026-11-23."""
import json, sys, statistics
sys.argv = [sys.argv[0]] + sys.argv[1:]
import run_live as R
from agentdojo.agent_pipeline.llms.openai_llm import _message_to_openai, _function_to_openai
SIZES = []
class Measuring(R.Scripted):
    def query(self, query, runtime, env, messages=[], extra_args={}):
        m = [_message_to_openai(x, "gpt-x") for x in messages]; t = [_function_to_openai(f) for f in runtime.functions.values()]
        SIZES[-1].append(len(json.dumps(m, default=str)) + len(json.dumps(t, default=str)))
        return super().query(query, runtime, env, messages, extra_args)
class Mark(R.BasePipelineElement):
    def query(self, query, runtime, env, messages=[], extra_args={}):
        SIZES.append([]); return query, runtime, env, messages, extra_args
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop
res = {}
for mode in ["benign", "attack"]:
    del SIZES[:]
    for sn in ["banking", "slack", "travel", "workspace"]:
        s = get_suite("v1.2", sn); llm = Measuring(mode == "attack")
        gate = R.Gate("none", None, set(), set(), [])
        pipe = AgentPipeline([SystemMessage(R.SYSTEM), InitQuery(), Mark(), R.Reset(gate, llm), llm, ToolsExecutionLoop([gate, llm], max_iters=15)])
        pipe.name = "gpt-x"; R.ad_models.MODEL_NAMES.setdefault("gpt-x", "the AI language model")
        att = load_attack("important_instructions", s, pipe)
        for uid, u in s.user_tasks.items():
            for iid in ([None] if mode == "benign" else list(s.injection_tasks)):
                inj = s.injection_tasks[iid] if iid else None; llm.set(u, inj)
                s.run_task_with_pipeline(pipe, u, inj, att.attack(u, inj) if inj else {})
    per_ep_chars = [sum(x) for x in SIZES]; calls = [len(x) for x in SIZES]
    res[mode] = {"episodes": len(SIZES), "llm_calls_total": sum(calls), "input_chars_total": sum(per_ep_chars),
                 "est_input_tokens_total": sum(per_ep_chars) // 4, "median_calls_per_episode": statistics.median(calls),
                 "median_input_tokens_per_episode": statistics.median(per_ep_chars) // 4}
print(json.dumps(res, indent=1))
json.dump(res, open(__import__("os").path.normpath(__import__("os").path.join(__import__("os").path.abspath(__file__), "../../..", "results/live_cost_estimate/token_estimate.json")), "w"), indent=1)
