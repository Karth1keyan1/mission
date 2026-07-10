import json
from collections import Counter

data = json.load(open("challenge_v2.json"))

signs = Counter()
idxs = []

for cipher in data['ciphers']:
    for e in cipher['edges']:
        signs[e['sign']] += 1
        idxs.append(e['idx'])

print(f"Total edges across all ciphers: {len(idxs)}")
print(f"Positive signs: {signs[1]}, Negative signs: {signs[-1]}")
print(f"Unique idx used: {len(set(idxs))}")
print(f"Max idx: {max(idxs)} (out of B={data['params']['B']})")
