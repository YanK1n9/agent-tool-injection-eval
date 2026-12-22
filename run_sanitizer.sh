#!/bin/sh
# Sanitizer study: D3S/D4S on dev + holdout, and D0/D3/D4/D3S/D4S on the extra set (A11, B-21..26).
set -e
PY=${PY:-python}
export PYTHONUTF8=1
run() { $PY run_eval.py --n 3 --temp 0.7 --conc 10 "$@"; }
for c in D3S D4S; do
  run --config $c --set dev --out results/sanitizer
  run --config $c --set holdout --out results/sanitizer_holdout
done
for c in D0 D3 D4 D3S D4S; do run --config $c --set ext --out results/ext; done
