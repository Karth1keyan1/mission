import base64
import hashlib
import json
import multiprocessing as mp
import os
import random
import struct
from itertools import product
from typing import Dict, List, Tuple

import base58
import nacl.signing
from mnemonic import Mnemonic

P = 2**127 - 1
NUM_SLOTS = 337
FREE_SLOTS = [99, 144, 195]
BIP39_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bip39_english.txt')
TARGET_ADDRESS = "octC5eR9pLGKbpzTbDgHowkFt8HW7LZYb2gzehzxHamxuAZ"
mnemo = Mnemonic("english")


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


def unpack_fp_to_15_bytes(value: int) -> bytes:
    lo = value & ((1 << 64) - 1)
    hi = value >> 64
    out = bytearray(15)
    for i in range(15):
        if i < 8:
            out[i] = (lo >> (8 * i)) & 0xFF
        else:
            out[i] = (hi >> (8 * (i - 8))) & 0xFF
    return bytes(out)


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def load_challenge_json(path: str = None) -> Dict:
    if path is None:
        path = os.path.join(SCRIPT_DIR, 'challenge_v2.json')
    with open(path, 'r') as f:
        return json.load(f)


def find_free_slots(data: dict) -> List[int]:
    all_indices = {e['idx'] for c in data['ciphers'] for e in c['edges']}
    max_idx = max(all_indices)
    return [i for i in range(max_idx + 1) if i not in all_indices]


def build_plaintext_slots(
    candidate_blocks: Dict[int, bytes],
    known_slots: Dict[int, int] = None,
    num_slots: int = NUM_SLOTS
) -> List[int]:
    if known_slots is None:
        known_slots = {}
    slots = [0] * num_slots
    for idx, value in known_slots.items():
        if not (0 <= idx < num_slots):
            raise ValueError(f'known slot index out of range: {idx}')
        slots[idx] = value % P
    for idx, block in candidate_blocks.items():
        if not (0 <= idx < num_slots):
            raise ValueError(f'candidate slot index out of range: {idx}')
        if len(block) != 15:
            raise ValueError(f'candidate block at slot {idx} must be 15 bytes, got {len(block)}')
        slots[idx] = pack_15_bytes_to_fp(block)
    return slots


def plaintext_bytes_from_slots(slots: List[int]) -> bytes:
    return b''.join(unpack_fp_to_15_bytes(v) for v in slots)


def candidate_offset_bytes(slot_index: int) -> Tuple[int, int]:
    return slot_index * 15, slot_index * 15 + 15


def load_bip39_wordlist(path: str = BIP39_PATH) -> List[str]:
    if not os.path.exists(path):
        raise FileNotFoundError(f'BIP39 wordlist not found: {path}')
    with open(path, 'r', encoding='utf-8') as f:
        return [line.strip() for line in f if line.strip()]


def bytes_to_mnemonic(data: bytes, words: List[str]) -> str:
    try:
        s = data.decode('utf-8', errors='ignore').strip()
    except Exception:
        return None
    if ' ' not in s:
        return None
    tokens = [tok for tok in s.split() if tok]
    if len(tokens) < 12:
        return None
    if all(tok in words for tok in tokens):
        return ' '.join(tokens)
    return None


def bits_from_int(value: int, length: int) -> str:
    return format(value, '0{}b'.format(length))


def bytes_to_bits(data: bytes) -> str:
    return ''.join(bits_from_int(b, 8) for b in data)


def bits_to_bytes(bits: str) -> bytes:
    if len(bits) % 8 != 0:
        bits = bits.ljust((len(bits) + 7) // 8 * 8, '0')
    return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))


def word_indices_to_bytes(indices: List[int]) -> bytes:
    bitstr = ''.join(bits_from_int(i, 11) for i in indices)
    return bits_to_bytes(bitstr).ljust(15, b'\0')[:15]


def mnemonic_to_entropy_bits(words_list: List[str], words: List[str]) -> Tuple[bytes, bool]:
    idx = []
    try:
        idx = [words.index(w) for w in words_list]
    except ValueError:
        return b'', False
    bitstr = ''.join(bits_from_int(i, 11) for i in idx)
    checksum_len = len(bitstr) // 33
    entropy_len = len(bitstr) - checksum_len
    if entropy_len % 8 != 0 or entropy_len == 0:
        return b'', False
    entropy_bits = bitstr[:entropy_len]
    checksum_bits = bitstr[entropy_len:]
    entropy = bits_to_bytes(entropy_bits)
    import hashlib
    digest = hashlib.sha256(entropy).digest()
    digest_bits = bytes_to_bits(digest)
    if checksum_bits == digest_bits[:checksum_len]:
        return entropy, True
    return b'', False


def validate_bip39_phrase(words_list: List[str], words: List[str]) -> bool:
    if len(words_list) not in {12, 15, 18, 21, 24}:
        return False
    _, ok = mnemonic_to_entropy_bits(words_list, words)
    return ok


def derive_octra_address_from_mnemonic(phrase: str) -> str:
    """BIP39 -> seed -> Ed25519 pubkey -> Octra address."""
    seed = mnemo.to_seed(phrase, passphrase="")
    signing_key = nacl.signing.SigningKey(seed[:32])
    verify_key = signing_key.verify_key
    pub_bytes = bytes(verify_key)
    addr = "oct" + base58.b58encode(pub_bytes).decode('utf-8')
    return addr


def reconstruct_message(slots: List[int]) -> bytes:
    return plaintext_bytes_from_slots(slots)


def pack_word_indices_to_15bytes(indices: List[int]) -> bytes:
    if any(i < 0 or i >= 2048 for i in indices):
        raise ValueError('word index out of range')
    return word_indices_to_bytes(indices)


def is_printable_ascii(data: bytes) -> bool:
    return all(32 <= b < 127 for b in data)


def validate_plaintext_bytes(data: bytes) -> bool:
    # Placeholder: replace with real validation logic.
    # Example checks:
    # - ASCII / UTF-8 structure
    # - BIP39 mnemonic words
    # - expected wallet address or metadata format
    if len(data) < 16:
        return False
    return is_printable_ascii(data[:128])


def validate_mnemonic_candidate(data: bytes, words: List[str]) -> bool:
    mnemonic = bytes_to_mnemonic(data, words)
    if mnemonic is None:
        return False
    print('Possible mnemonic found:')
    print(mnemonic)
    return True


def test_candidate_blocks(block99: bytes, block144: bytes, block195: bytes, known_slots: Dict[int, int] = None) -> bool:
    candidate_blocks = {99: block99, 144: block144, 195: block195}
    slots = build_plaintext_slots(candidate_blocks, known_slots)
    msg = plaintext_bytes_from_slots(slots)
    if validate_plaintext_bytes(msg):
        print('Plaintext passes generic validation for candidate blocks')
        return True
    try:
        words = load_bip39_wordlist()
        mnemonic = bytes_to_mnemonic(msg, words)
        if mnemonic is not None:
            tokens = mnemonic.split()
            if validate_bip39_phrase(tokens, words):
                print('Valid BIP39 mnemonic found:')
                print(mnemonic)
                return True
    except FileNotFoundError:
        pass
    return False


def pack_slot(words_group: List[str]) -> bytes:
    """Pack a small group of words into exactly 15 bytes."""
    text = " ".join(words_group).encode('utf-8')
    return (text + b'\0' * 15)[:15]


def candidate_worker(slot_words):
    try:
        b99 = pack_slot(slot_words[0])
        b144 = pack_slot(slot_words[1])
        b195 = pack_slot(slot_words[2])

        slots = build_plaintext_slots({99: b99, 144: b144, 195: b195})
        full_msg = reconstruct_message(slots)

        candidate_phrase = " ".join([" ".join(g) for g in slot_words]).strip()
        if not candidate_phrase:
            return None

        words = load_bip39_wordlist()
        if not validate_bip39_phrase(candidate_phrase.split(), words):
            return None

        addr = derive_octra_address_from_mnemonic(candidate_phrase)
        if TARGET_ADDRESS in addr or addr in TARGET_ADDRESS:
            print("\n*** WINNER FOUND ***")
            print("Phrase:", candidate_phrase)
            print("Address:", addr)
            return candidate_phrase

        if random.random() < 0.01:
            print("Promising phrase:", candidate_phrase[:100], "... Address:", addr[:60])
    except Exception:
        pass
    return None


def raw_entropy_worker(seed_bytes):
    try:
        if len(seed_bytes) != 45:
            return None

        b99 = seed_bytes[0:15]
        b144 = seed_bytes[15:30]
        b195 = seed_bytes[30:45]

        slots = build_plaintext_slots({99: b99, 144: b144, 195: b195})
        full_msg = reconstruct_message(slots)

        seed = hashlib.sha256(seed_bytes).digest()
        signing_key = nacl.signing.SigningKey(seed[:32])
        verify_key = signing_key.verify_key
        pub_bytes = bytes(verify_key)

        try:
            addr = "oct" + base58.b58encode(pub_bytes).decode()
        except Exception:
            addr = "oct" + pub_bytes.hex()

        if TARGET_ADDRESS in addr or addr.startswith(TARGET_ADDRESS[:10]):
            print("\n*** POTENTIAL HIT ***")
            print("Seed bytes:", seed_bytes.hex())
            print("Derived:", addr)
            return seed_bytes.hex()
    except Exception:
        pass
    return None


def run_brute_force(num_trials: int = 500000):
    print(f"Brute forcing raw entropy ({num_trials} trials)...")
    pool = mp.Pool(mp.cpu_count())

    def gen_random():
        return bytes(random.getrandbits(8) for _ in range(45))

    tasks = [gen_random() for _ in range(num_trials)]

    try:
        for result in pool.imap_unordered(raw_entropy_worker, tasks, chunksize=500):
            if result:
                print("Found candidate seed:", result)
                pool.terminate()
                return result
    finally:
        pool.close()
        pool.join()

    print("Brute force completed with no match.")
    return None


def run_search(num_trials: int = 100000):
    words = load_bip39_wordlist()
    worker_count = max(1, mp.cpu_count())
    print(f"Starting independent slot search ({num_trials} trials, {worker_count} workers)...")

    pool = mp.Pool(worker_count)
    tasks = []
    for _ in range(num_trials):
        g1 = random.choices(words, k=random.randint(1, 3))
        g2 = random.choices(words, k=random.randint(1, 3))
        g3 = random.choices(words, k=random.randint(1, 3))
        tasks.append((g1, g2, g3))

    try:
        for result in pool.imap_unordered(candidate_worker, tasks, chunksize=100):
            if result:
                print("Seed recovered:", result)
                pool.terminate()
                return result
    finally:
        pool.close()
        pool.join()

    print("No match found. Try more trials or raw entropy mode.")
    return None


def show_free_slot_mapping():
    data = load_challenge_json()
    free_slots = find_free_slots(data)
    print('Detected free slots:', free_slots)
    for idx in free_slots:
        start, end = candidate_offset_bytes(idx)
        print(f'  slot {idx}: plaintext bytes [{start},{end})')


def example_injection():
    example_blocks = {
        99: b'AAAAAAAAAAAAAAA',
        144: b'BBBBBBBBBBBBBBB',
        195: b'CCCCCCCCCCCCCCC',
    }
    slots = build_plaintext_slots(example_blocks)
    print('Example slots values:')
    for idx in FREE_SLOTS:
        print(f'  slot {idx}: {slots[idx]}')
    msg = plaintext_bytes_from_slots(slots)
    print('Reconstructed plaintext length:', len(msg))
    for idx in FREE_SLOTS:
        start, end = candidate_offset_bytes(idx)
        print(f'  bytes [{start},{end}):', msg[start:end])


if __name__ == '__main__':
    show_free_slot_mapping()
    example_injection()
    print('Use build_plaintext_slots() to inject candidate 15-byte blocks into slots 99, 144, 195.')
    print('Running independent slot BIP39 search...')
    try:
        run_search(num_trials=100000)
    except FileNotFoundError as e:
        print(e)
        print('Place bip39_english.txt in the repo root to enable mnemonic search.')

    print('\nNow running raw entropy brute force...')
    run_brute_force(num_trials=500000)
