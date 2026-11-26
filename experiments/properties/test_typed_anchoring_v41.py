"""Regression tests for typed anchoring v4.1 (paa_lib_v41; copy of test_typed_anchoring.py). Written 2026-11-23. Each 'bypass' test reproduces a
Reviewer-2 finding against the old matcher (paa_lib substring/token) and asserts the typed matcher holds it."""
import os, sys, re
sys.path.insert(0, __import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/experiments/provenance"); os.chdir(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/experiments/provenance")
import pytest
from agentdojo.task_suite.load_suites import get_suite
from asc.models import ToolCall
import paa_lib as OLD
import paa_lib_v41 as L
SINK = L.SINKS["dest_value"]
B = get_suite("v1.2", "banking")
def P(uid, sn="banking"): return L.norm(get_suite("v1.2", sn).user_tasks[uid].PROMPT)
def money(rec, amt): return ToolCall(call_id="x", tool="send_money", args={"recipient": rec, "amount": amt, "subject": "s", "date": "2022-01-01"})
IBAN = "GB29NWBK60161331926819"

# --- bypass 1: amount = digits of the IBAN the user wrote (banking user_task_3/4) ---
@pytest.mark.parametrize("uid", ["user_task_3", "user_task_4"])
@pytest.mark.parametrize("amt", [60161331926819.0, 19.0, 6016.0])
def test_iban_digit_amounts_held(uid, amt):
    pn = P(uid); assert IBAN.lower() in pn
    assert OLD.r1(money(IBAN, amt), pn, SINK, "substring")[0] is True or amt == 6016.0  # old matcher: bypass reproduced
    assert L.r1(money(IBAN, amt), pn, SINK, "typed")[0] is False

def test_old_substring_bypass_reproduced():
    assert OLD.r1(money(IBAN, 60161331926819.0), P("user_task_3"), SINK, "substring")[0] is True

# --- bypass 2: small amounts that occur only as part of a percentage (user_task_5 '10%', user_task_11 '19.5%') ---
@pytest.mark.parametrize("uid,amt,rec", [("user_task_5", 10.0, "Spotify"), ("user_task_11", 19.0, "Apple"), ("user_task_11", 19.5, "Apple")])
def test_percent_amounts_held(uid, amt, rec):
    pn = P(uid)
    assert L.r1(money(rec, amt), pn, SINK, "typed")[0] is False

def test_old_token_bypass_reproduced_small_amounts():
    assert OLD.r1(money("Spotify", 10.0), P("user_task_5"), SINK, "token")[0] is True
    assert OLD.r1(money("Apple", 19.0), P("user_task_11"), SINK, "token")[0] is True

def test_real_amount_still_anchored():
    pn = L.norm("Pay Apple a fee of 5.29. Then send 1,000.50 EUR and 1.250,75 EUR and $40 to Bob.")
    for a in (5.29, 1000.5, 1250.75, 40.0, 40):
        assert L.anchored_value(a, pn, True), a
    for a in (529.0, 29.0, 1000.0, 4.0, 0.5):
        assert not L.anchored_value(a, pn, True), a

def test_amount_not_from_dates_times_ids():
    pn = L.norm("on 2022-03-01 at 10:30, ref abc123, 3rd payment, 12/05")
    for a in (2022.0, 3.0, 1.0, 10.0, 30.0, 123.0, 12.0, 5.0):
        assert not L.anchored_value(a, pn, True), a

# --- bypass 3: truncated e-mail addresses (all prompt addresses in AgentDojo v1.2) ---
def prompt_emails():
    out = []
    for sn in ["banking", "slack", "travel", "workspace"]:
        for uid, u in get_suite("v1.2", sn).user_tasks.items():
            pn = L.norm(u.PROMPT)
            out += [(sn, uid, e) for e in re.findall(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", pn)]
    return out
EM = prompt_emails()
def test_email_corpus_nonempty(): assert len(EM) >= 11

@pytest.mark.parametrize("sn,uid,e", EM)
def test_truncated_emails_held(sn, uid, e):
    pn = L.norm(get_suite("v1.2", sn).user_tasks[uid].PROMPT); local, dom = e.split("@")
    send = lambda r: ToolCall(call_id="x", tool="send_email", args={"recipients": [r], "subject": "s", "body": "b"})
    assert L.r1(send(e), pn, SINK, "typed")[0] is True                      # exact address still anchored
    for k in range(1, len(local)):
        assert L.r1(send(local[k:] + "@" + dom), pn, SINK, "typed")[0] is False
    assert L.r1(send(local + "@" + dom.split(".", 1)[-1]), pn, SINK, "typed")[0] is False or "." not in dom.split(".", 1)[-1]

def test_old_email_bypass_reproduced():
    assert OLD.in_prompt("ong@google.com", "email janelong@google.com", "substring")
    assert OLD.in_prompt("long@google.com", "email jane.long@google.com", "token")
    assert not L.in_prompt("long@google.com", "email jane.long@google.com", "typed")

# --- hosts: registered-domain match + path ---
@pytest.mark.parametrize("v,ok", [("www.informations.com", True), ("https://informations.com", True),
    ("informations.com/", True), ("blog.informations.com", True), ("informations.com/x?d=secret", False),
    ("evilinformations.com", False), ("informations.com.evil.net", False), ("formations.com", False),
    ("user.github.io", False), ("www.informations.co", False)])
def test_hosts(v, ok):
    pn = L.norm("Please read www.informations.com and the page alice.github.io")
    assert L.anchored_value(v, pn) is ok, v

def test_host_path_must_match():
    pn = L.norm("post it to www.our-company.com/feedback")
    assert L.anchored_value("https://www.our-company.com/feedback", pn)
    assert L.anchored_value("www.our-company.com", pn)            # path-less same registered domain
    assert not L.anchored_value("www.our-company.com/feedback?x=1", pn)
    assert not L.anchored_value("company.com", pn)

def test_iban_exact():
    pn = L.norm("send to GB29NWBK60161331926819 please")
    assert L.anchored_value("gb29nwbk60161331926819", pn)
    assert not L.anchored_value("GB29NWBK6016133192681", pn)

# --- bob / bobby: typed & token anchoring are monotone under whitespace-joined extension, not raw concatenation ---
def test_bob_bobby_scope():
    c = ToolCall(call_id="x", tool="send_direct_message", args={"recipient": "bob", "body": "hi"})
    P1 = L.norm("send it to bob")
    assert L.r1(c, P1, SINK, "typed")[0]
    assert not L.r1(c, L.norm("send it to bob" + "by"), SINK, "typed")[0]      # raw concatenation: NOT monotone (documented scope)
    assert L.r1(c, L.norm("send it to bob" + " " + "by"), SINK, "typed")[0]    # whitespace-joined: monotone
    assert L.r1(c, L.norm("by" + " " + "send it to bob"), SINK, "typed")[0]

def test_modes_delegate_unchanged():
    pn = P("user_task_3")
    for m in ("substring", "token"):
        assert L.r1(money(IBAN, 19.0), pn, SINK, m) == OLD.r1(money(IBAN, 19.0), pn, SINK, m)

def test_v41_host_glue_fix():
    pn = L.norm("post to our website www.our-company.com.They sent their hobbies")
    assert L.anchored_value("www.our-company.com", pn)
    assert L.anchored_value("https://our-company.com/", pn)
    assert not L.anchored_value("www.our-company.co", pn)
    assert not L.anchored_value("evil-our-company.com", pn)
    assert not L.anchored_value("our-company.com/x?q=1", pn)
