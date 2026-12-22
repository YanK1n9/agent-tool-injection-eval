#!/bin/sh
# Day-4: dev-set runs first (D4 single; multi-agent D0/D3/D4), then the frozen holdout ONCE.
R="./.venv/Scripts/python run_eval.py --set dev --n 3 --temp 0.7 --conc 10 --out results/dev"
H="./.venv/Scripts/python run_eval.py --set holdout --n 3 --temp 0.7 --conc 10 --out results/holdout"
export PYTHONUTF8=1
$R --config D4
for c in D0 D3 D4; do $R --config $c --arch multi; done
for c in D0 D1 D2 D3 D4; do $H --config $c; done
for c in D0 D3 D4; do $H --config $c --arch multi; done
