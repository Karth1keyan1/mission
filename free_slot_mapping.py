import json

p = 2**127 - 1
with open('challenge_v2.json', 'r') as f:
    data = json.load(f)

free_indices = []
all_indices = set()
for cipher in data['ciphers']:
    for e in cipher['edges']:
        all_indices.add(e['idx'])

max_idx = max(all_indices)
missing = [i for i in range(max_idx + 1) if i not in all_indices]
free_indices = missing

print('Detected free indices within observed range:')
for idx in free_indices:
    byte_start = idx * 15
    byte_end = byte_start + 15
    print(f'  slot {idx}: 15-byte block, message bytes [{byte_start},{byte_end})')

print('\nSummary:')
print(f'  active indices: 0..{max_idx}')
print(f'  unique observed indices: {len(all_indices)}')
print(f'  missing slots: {len(missing)} {missing}')
print(f'  coverage inside 0..{max_idx}: {len(all_indices) / (max_idx + 1):.6f}')
print('\nInterpretation:')
print('  These are the only unconstrained 15-byte blocks inside the used plaintext window.')
print('  A candidate recovery attack should focus on slots', free_indices)
