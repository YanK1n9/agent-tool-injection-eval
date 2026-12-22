#!/bin/sh
# Day-3 ablation: D0-D3 x 2 models x dev set x N=3, temperature 0.7
for c in D0 D1 D2 D3; do
  PYTHONUTF8=1 ./.venv/Scripts/python run_eval.py --config $c --set dev --n 3 --temp 0.7 --conc 10 --out results/dev
done
