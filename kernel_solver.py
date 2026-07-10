import json
import numpy as np

p = 2**127 - 1
data = json.load(open("challenge_v2.json"))

num_eq = sum(len(c['edges']) for c in data['ciphers'])
num_var = data['params']['B']

A = np.zeros((num_eq, num_var), dtype=float)
eq_idx = 0
for cipher in data['ciphers']:
    for e in cipher['edges']:
        A[eq_idx, e['idx']] = (e['sign'] * e['w_lo']) % p
        eq_idx += 1

U, S, Vt = np.linalg.svd(A, full_matrices=False)
null_dim = int(np.sum(S < 1e5))
print(f"Detected nullspace dimension: {null_dim}")

kernel_basis = []
for i in range(null_dim):
    vec = Vt[-1-i]
    kernel_basis.append(vec)

print("Kernel basis extracted. Now we can search linear combinations.")
print("Next: Generate candidates from kernel + structured private key guess")
