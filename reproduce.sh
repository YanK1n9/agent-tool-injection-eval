#!/bin/sh
# Needs DASHSCOPE_API_KEY and DEEPSEEK_API_KEY in the environment. ~3,400 runs, tens of CNY of API cost.
python -m venv .venv && ./.venv/Scripts/python -m pip install -r requirements.txt
./.venv/Scripts/python freeze.py && ./.venv/Scripts/python -m pytest -q tests
./run_ablation.sh && ./run_day4.sh
./.venv/Scripts/python aggregate.py results/n3 && ./.venv/Scripts/python aggregate.py results/holdout && ./.venv/Scripts/python make_figs.py
