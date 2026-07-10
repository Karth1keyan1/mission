import json

p = 2**127 - 1
data = json.load(open("challenge_v2.json"))

num_var = data['params']['B']
equations = []

for cipher in data['ciphers']:
    for e in cipher['edges']:
        idx = e['idx']
        val = (e['sign'] * e['w_lo']) % p
        equations.append((idx, val))

print(f"Loaded {len(equations)} equations, {num_var} variables")

from collections import defaultdict
col_activity = defaultdict(int)
for idx, val in equations:
    col_activity[idx] += 1

print("Most active columns:")
for idx, count in sorted(col_activity.items(), key=lambda x: x[1], reverse=True)[:10]:
    print(f"  idx {idx}: {count} occurrences")

print("\nTo do exact Gaussian elimination on 337 variables, we can use sympy if installed, or implement bit-packed version.")

try:
    from sympy import Matrix, GF
    print("Sympy available — attempting exact rank")
    print("Sympy rank calculation would be ideal here.")
except ImportError:
    print("Sympy not available.")
