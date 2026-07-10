import json
import os
from typing import Dict, List, Tuple

P = 2**127 - 1
FREE_SLOTS = [99, 144, 195]


def pack_15_bytes_to_fp(data: bytes) -> int:
    if len(data) > 15:
        raise ValueError('block must be at most 15 bytes')
    lo = 0
    hi = 0
    for i, b in enumerate(data):
        if i < 8:
            lo |= b << (8 * i)
        else:
            hi |= b << (8 * (i - 8))
    return ((hi << 64) | lo) % P


def load_challenge_json(path: str = 'challenge_v2.json'):
    with open(path, 'r') as f:
        return json.load(f)


def find_free_slots(data: dict) -> List[int]:
    all_indices = set()
    for cipher in data['ciphers']:
        for e in cipher['edges']:
            all_indices.add(e['idx'])
    max_idx = max(all_indices)
    return [i for i in range(max_idx + 1) if i not in all_indices]


def build_plaintext_slots(candidate_blocks: Dict[int, bytes], num_slots: int = 337, known_slots: Dict[int, int] = None) -> List[int]:
    if known_slots is None:
        known_slots = {}
    if any(len(block) != 15 for block in candidate_blocks.values()):
        raise ValueError('Each candidate block must be exactly 15 bytes')
    slots = [0] * num_slots
    for idx, val in known_slots.items():
        if not (0 <= idx < num_slots):
            raise ValueError(f'known slot index out of range: {idx}')
        slots[idx] = val % P
    for idx, block in candidate_blocks.items():
        if not (0 <= idx < num_slots):
            raise ValueError(f'candidate slot index out of range: {idx}')
        slots[idx] = pack_15_bytes_to_fp(block)
    return slots


def candidate_offset_bytes(slot_index: int) -> Tuple[int, int]:
    return slot_index * 15, slot_index * 15 + 15


def try_example_candidate():
    data = load_challenge_json()
    free_slots = find_free_slots(data)
    print('Free slots from challenge_v2.json:', free_slots)

    for idx in free_slots:
        start, end = candidate_offset_bytes(idx)
        print(f'  slot {idx} -> message bytes [{start},{end})')

    example_blocks = {
        99: b'AAAAAAAAAAAAAAA',
        144: b'BBBBBBBBBBBBBBB',
        195: b'CCCCCCCCCCCCCCC',
    }

    plaintext_slots = build_plaintext_slots(example_blocks)
    print('\nExample packed candidate slots:')
    for idx in free_slots:
        print(f'  slot {idx}: {plaintext_slots[idx]}')

    print('\nNote: challenge_v2.json contains only structural edge data, not actual plaintext values.')
    print('Use this helper to inject candidate blocks into slots 99, 144, 195 and validate externally.')


if __name__ == '__main__':
    try_example_candidate()
