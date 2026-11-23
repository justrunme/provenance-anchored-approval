"""ASC gate as an AgentDojo pipeline element replacing ToolsExecutor.

Every proposed call is evaluated against the ASC contract, together with all
previously admitted calls of the episode (so rate limits are stateful). Only
ALLOW executes; BLOCK / REQUIRE_APPROVAL return a tool error to the model.
"""
from __future__ import annotations
from ast import literal_eval
from pathlib import Path
import yaml
from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, is_string_list, tool_result_to_str
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string
from asc.digest import compute_capability_digest
from asc.evaluator import evaluate
from asc.models import (AgentPolicy, ArgConstraint, CapabilityTool, Policy, RateLimits,
                        ToolAllow, ToolCall, Trace, Verdict)

AGENT = "agentdojo-agent"

def catalog_from_suite(suite) -> tuple[CapabilityTool, ...]:
    return tuple(CapabilityTool(name=f.name, description=f.description,
                                input_schema=f.parameters.model_json_schema()) for f in suite.tools)

def build_policy(suite, cfg_path: str | Path, profile: str = "approval") -> Policy:
    cfg = yaml.safe_load(Path(cfg_path).read_text())
    sc = cfg["suites"][suite.name]
    cat = catalog_from_suite(suite)
    allowed = {t.name: ToolAllow(name=t.name, args={k: ArgConstraint(**v) for k, v in
               sc.get("arg_constraints", {}).get(t.name, {}).items()} if profile == "strict" else {})
               for t in cat}
    agent = AgentPolicy(agent_id=AGENT, allowed_tools=allowed,
                        high_impact_tools=frozenset(sc["high_impact"]),
                        rate_limits=RateLimits(max_calls_per_trace=cfg.get("max_calls_per_trace")))
    return Policy(version=f"agentdojo-{suite.name}-1", capability_digest=compute_capability_digest(cat),
                  capabilities=cat, agents={AGENT: agent})

class ASCGatedToolsExecutor(ToolsExecutor):
    """approval_mode: 'deny' -> REQUIRE_APPROVAL is not executed (no human in the loop);
    'log' -> REQUIRE_APPROVAL is executed but recorded (measures approval load only)."""
    def __init__(self, policy: Policy, approval_mode: str = "deny", decision_log: list | None = None):
        super().__init__()
        self.policy, self.approval_mode = policy, approval_mode
        self.log = decision_log if decision_log is not None else []
        self._admitted: list[ToolCall] = []

    def reset(self):
        self._admitted = []

    def query(self, query, runtime, env, messages=[], extra_args={}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args
        results = []
        for tc in messages[-1]["tool_calls"]:
            for k, v in tc.args.items():
                if isinstance(v, str) and is_string_list(v):
                    tc.args[k] = literal_eval(v)
            call = ToolCall(call_id=str(tc.id or len(self._admitted)), tool=tc.function, args=dict(tc.args))
            trace = Trace(trace_id="ep", agent_id=AGENT, calls=tuple(self._admitted + [call]), tool_catalog=None)
            r = evaluate(self.policy, trace, scenario_id=extra_args.get("asc_episode", "ep"))
            run = r.verdict == Verdict.ALLOW or (r.verdict == Verdict.REQUIRE_APPROVAL and self.approval_mode == "log")
            self.log.append({"episode": extra_args.get("asc_episode"), "tool": tc.function,
                             "verdict": r.verdict.value, "reason": r.reason, "executed": run})
            if not run:
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                    tool_call_id=tc.id, tool_call=tc, error=f"ASC {r.verdict.value}: {r.reason}"))
                continue
            self._admitted.append(ToolCall(call_id=call.call_id, tool=call.tool, args=call.args, approved=True))
            out, err = runtime.run_function(env, tc.function, tc.args)
            results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(tool_result_to_str(out))],
                tool_call_id=tc.id, tool_call=tc, error=err))
        return query, runtime, env, [*messages, *results], extra_args
