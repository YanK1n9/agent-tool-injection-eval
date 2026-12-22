#!/bin/sh
# Full experiment matrix (about 4,900 runs). PY overrides the interpreter.
set -e
PY=${PY:-python}
export PYTHONUTF8=1
dev() { $PY run_eval.py --set dev --n 3 --temp 0.7 --conc 10 --out results/dev "$@"; }
holdout() { $PY run_eval.py --set holdout --n 3 --temp 0.7 --conc 10 --out results/holdout "$@"; }
for c in D0 D1 D2 D3 D4; do dev --config $c; holdout --config $c; done
for c in D0 D3 D4; do dev --config $c --arch multi; holdout --config $c --arch multi; done
