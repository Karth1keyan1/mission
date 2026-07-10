import json
import time

p = 2**127 - 1
data = json.load(open("challenge_v2.json"))

num_eq = sum(len(c['edges']) for c in data['ciphers'])
num_var = data['params']['B']

print(f"Building {num_eq} x {num_var} matrix over GF({p})...")

start = time.time()
A = [[0 for _ in range(num_var + 1)] for _ in range(num_eq)]

eq_idx = 0
for cipher in data['ciphers']:
    for e in cipher['edges']:
        idx = e['idx']
        val = (e['sign'] * e['w_lo']) % p
        A[eq_idx][idx] = val
        eq_idx += 1

print(f"Matrix built in {time.time() - start:.2f} seconds")
print("Computing rank (this may take a minute)...")

try:
    import numpy as np
    A_np = np.array(A)[:, :num_var] % p
    rank = np.linalg.matrix_rank(A_np.astype(float))
    print(f"Approximate rank: {rank} / {num_var}")
except ImportError:
    print("Numpy not available. Rank calculation skipped.")

print("\nNext step: If rank < 337, we can find the kernel and combine with plaintext model.")
