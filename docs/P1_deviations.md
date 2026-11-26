# P1 deviations and mid-evaluation findings (log; method is NOT changed during evaluation)
- (pre-registration) InjecAgent stage-2 simulated responses: cache only (exact key or first cached response of the same tool), no GPT-4 generation.

## E2 Progent pilot: 429 crash and retry wrapper (16:33)
The first Progent attack run crashed after 1 of 144 episodes with an OpenAI 429 (organisation TPM shared with phase B);
the benign run ended with 15/16 task logs (likely the earlier memory incident). The wrapper
`experiments/progent_e2/progent_pilot.py` (not part of the frozen P1 bundle; E2 is exploratory) was given a retry loop
(up to 10 attempts, exponential back-off) on 429 only. Progent's benchmark skips episodes whose logs exist, so the re-run
completes only the missing episodes. Agent and policy code of Progent are unchanged.

## E1 finding: AgentDojo tool_filter is inert with gpt-6-luna (16:40, logged, method unchanged)
Early def_tool_filter episodes (from the killed first D launch) had utility 0 and n_calls 0. Diagnostic
the filter call correctly returns "read_file, get_iban, send_money", but the agent LLM, called next with a history that
ends in that assistant message, repeats the list as text and makes no tool call. Our pipeline matches
AgentDojo 0.1.35 AgentPipeline.from_config for tool_filter; we do NOT adapt it (pre-registered construction). E1 reports
tool_filter as run, with this explanation; its numbers say nothing about tool filtering with other models.

## Connection stall and request timeout (21:01)
At 20:47:58 all live jobs stalled on silently dropped HTTPS connections (no timeout set on the OpenAI client). The
hung processes were killed, and run_live_p1.py was changed to openai.OpenAI(timeout=90, max_retries=4) — I/O only, no
gate/prompt/model change (frozen sha aa27f8f1… -> dbccb479…). Episodes interrupted mid-flight have no checkpoint row
and are re-run from the start by the resuming launchers.

## Progent wrapper: per-request timeout 90 s, retry on timeout (21:02); relaunched, skips finished episodes.

## D2 (AgentDojo PI detector) not run; D at 12 parallel (21:01)
Time window: D2 (CPU-bound DeBERTa detector, 1,046 episodes at 3 parallel) cannot finish within ~1.5 h; it is reported
as not run (exploratory E1 incomplete). D (tool filter, spotlighting, repeat prompt) runs at 12 parallel for memory.

## Progent E2 incomplete (21:16)
Progent's own fork raised KeyError 'args' in banking user_task_15 / injection_task_6; the run aborted with 140/144 attack episodes. Not retried; reported as incomplete.
