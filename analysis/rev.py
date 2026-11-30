"""Section 7.10 (robustness checks): Table X and its tests from data/summary_rev.csv.
Campaign A: LLM on CPU in the testbed VM; B: LLM on the host GPU. Rows with excluded = 1 (B, seed 10: host
degraded before the attack) are left out. Usage: python3 analysis/rev.py [data/summary_rev.csv]"""
import sys, numpy as np, pandas as pd
from scipy.stats import mannwhitneyu, t
d = pd.read_csv(sys.argv[1] if len(sys.argv) > 1 else 'data/summary_rev.csv')
a = d[(d.phase == 'attack') & (d.excluded == 0)]
def cell(c, sc, df): return a[(a.campaign == c) & (a.scenario == sc) & (a.defense == df)]
def ci(v):
    v = np.asarray(v, float); n = len(v)
    return v.mean(), (t.ppf(.975, n - 1) * v.std(ddof=1) / np.sqrt(n) if n > 1 else 0.0)
rows = [('A', 'flashcrowd', 'ppo4'), ('A', 'flashcrowd', 'ppo4c'), ('A', 'flashcrowd', 'gov_rule'),
        ('B', 'flashfree', 'ppo4'), ('B', 'flashfree', 'gov_rule'), ('B', 'flashfree', 'gpu_hqwen3b_v7'),
        ('A', 'injectx', 'ppo4'), ('A', 'injectx', 'gov_rule_v10c'), ('A', 'injectx', 'gov_hqwen3b_v7v10c'),
        ('B', 'injectx', 'gpu_hqwen3b_v7v10c'), ('A', 'flashota', 'ppo4'), ('A', 'flashota', 'gov_rule_v10c')]
print('TABLE X: campaign scenario defense n join(mean ± 95% CI) setup_fail(mean ± 95% CI)')
for c, sc, df in rows:
    x = cell(c, sc, df); j, s = ci(x['join_ok_%']), ci(x['setup_fail_%'])
    print(f'{c} {sc:10s} {df:20s} {len(x):2d}  {j[0]:5.1f} ± {j[1]:4.1f}   {s[0]:5.1f} ± {s[1]:4.1f}')
J = lambda k: cell(*k)['join_ok_%'].values
tests = [(rows[2], rows[0]), (rows[1], rows[0]), (rows[5], rows[3]), (rows[5], rows[4]), (rows[9], rows[8]),
         (rows[9], rows[7]), (rows[7], rows[8]), (rows[8], rows[6]), (rows[7], rows[6]), (rows[9], rows[6])]
res = []
for x, y in tests:
    u, p = mannwhitneyu(J(x), J(y), alternative='two-sided'); res.append((x, y, p, 2 * u / (len(J(x)) * len(J(y))) - 1))
order = sorted(range(len(res)), key=lambda i: res[i][2]); m = len(res); adj = [0] * m; run = 0
for rank, i in enumerate(order): run = max(run, min(1, (m - rank) * res[i][2])); adj[i] = run
print('\nMann-Whitney U, two-sided; Holm over the 10 comparisons')
for (x, y, p, r), h in zip(res, adj):
    print(f'{x[0]}:{x[2]:20s} vs {y[0]}:{y[2]:20s} {x[1]:10s} p = {p:.2g}  Holm p = {h:.2g}  r = {r:+.2f}')
