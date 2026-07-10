import json
from collections import defaultdict

p = 2**127 - 1
data = json.load(open("challenge_v2.json"))

num_var = data['params']['B']
equations = []

for cipher in data['ciphers']:
    for e in cipher['edges']:
        sign = e['sign']
        idx = e['idx']
        w = e['w_lo']
        equations.append((idx, (sign * w) % p))

print(f"Loaded {len(equations)} equations, {num_var} variables")

col_sum = defaultdict(int)
for idx, val in equations:
    col_sum[idx] += val

print("Columns with highest activity:")
for idx, s in sorted(col_sum.items(), key=lambda x: x[1], reverse=True)[:10]:
    print(f"  idx {idx}: sum = {s % p}")
