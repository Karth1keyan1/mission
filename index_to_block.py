import json
from collections import defaultdict

data = json.load(open("challenge_v2.json"))

free = [99, 144, 195]
print("Free indices:", free)

# Each cipher after 0 is a 15-byte block (from enc_text)
block_size = 15
num_data_ciphers = len(data['ciphers']) - 1
print(f"Number of data blocks: {num_data_ciphers} (each ~15 bytes)")

print("\nMapping attempt (rough):")
for idx in free:
    print(f"Index {idx} likely affects one of the later blocks (need edge distribution per cipher)")

index_usage = defaultdict(list)
for c_idx, cipher in enumerate(data['ciphers']):
    for e in cipher['edges']:
        if e['idx'] in free:
            index_usage[e['idx']].append(c_idx)

for idx in free:
    print(f"Index {idx} appears in ciphers: {index_usage[idx]}")
