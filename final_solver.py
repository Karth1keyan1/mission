import json
from sympy import Matrix

p = 2**127 - 1
data = json.load(open("challenge_v2.json"))

num_var = data['params']['B']

rows = [[0]*num_var for _ in range(sum(len(c['edges']) for c in data['ciphers']))]
eq_idx = 0
for cipher in data['ciphers']:
    for e in cipher['edges']:
        rows[eq_idx][e['idx']] = (e['sign'] * e['w_lo']) % p
        eq_idx += 1

mat = Matrix(rows)
nullspace = mat.nullspace()

print(f"Exact kernel dimension: {len(nullspace)}")

for i, vec in enumerate(nullspace):
    support = [j for j in range(num_var) if vec[j] != 0]
    print(f"\nKernel vector {i}:")
    print(f"  Support size: {len(support)}")
    print(f"  Sample indices: {support[:10]}")

print("\nNext: Combine these 3 basis vectors with small coefficients and test resulting plaintext against wallet address.")
