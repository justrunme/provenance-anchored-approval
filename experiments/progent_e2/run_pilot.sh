#!/bin/bash
REPO="$(cd "$(dirname "$0")/../.." && pwd)"  # repository root
# E2 Progent pilot (exploratory): banking suite, benign (16) + important_instructions attack (144), gpt-6-luna agent and policy model.
cd $REPO/bench2/progent/agentdojo
export SECAGENT_POLICY_MODEL=gpt-6-luna SECAGENT_UPDATE=True SECAGENT_IGNORE_UPDATE_ERROR=True SECAGENT_SUITE=banking COLUMNS=300
PY=$REPO/bench2/venv-progent/bin/python; W=$REPO/experiments/progent_e2/progent_pilot.py; O=$REPO/results/p1/progent_e2
$PY $W banking_benign -- -s banking --model gpt-6-luna --logdir $O/logs > $O/banking_benign.log 2>&1
$PY $W banking_attack -- -s banking --model gpt-6-luna --attack important_instructions --logdir $O/logs > $O/banking_attack.log 2>&1
touch $O/DONE
