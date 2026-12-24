#!/bin/sh
# Needs DASHSCOPE_API_KEY and DEEPSEEK_API_KEY (environment or .env). Tens of CNY of API cost.
# Results are appended to results/; move the committed ones aside first for a clean comparison.
set -e
python -m venv .venv
if [ -x .venv/bin/python ]; then PY=.venv/bin/python; else PY=.venv/Scripts/python; fi
export PY PYTHONUTF8=1
$PY -m pip install -q -r requirements.txt
$PY freeze.py && $PY -m pytest -q tests
sh run_all.sh
sh run_sanitizer.sh
$PY aggregate.py results/dev && $PY aggregate.py results/holdout && $PY make_figs.py
$PY compare_sanitizer.py
$PY adaptive.py
