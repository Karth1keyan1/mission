import hashlib
from searcher import load_bip39_wordlist, derive_octra_address_from_mnemonic

words = load_bip39_wordlist()
TARGET = 'octC5eR9pLGKbpzTbDgHowkFt8HW7LZYb2gzehzxHamxuAZ'
short_words = [w for w in words if len(w.encode('utf-8')) <= 4]
print('short words', len(short_words))


def bip39_checksum_ok(tokens):
    if len(tokens) not in (12, 15, 18, 21, 24):
        return False
    try:
        indices = [words.index(w) for w in tokens]
    except ValueError:
        return False
    bitstring = ''.join(f'{i:011b}' for i in indices)
    checksum_len = len(bitstring) // 33
    entropy_bits = bitstring[:-checksum_len]
    checksum_bits = bitstring[-checksum_len:]
    if len(entropy_bits) % 8 != 0 or len(entropy_bits) == 0:
        return False
    entropy_bytes = int(entropy_bits, 2).to_bytes((len(entropy_bits) + 7) // 8, 'big')
    hash_bits = ''.join(f'{b:08b}' for b in hashlib.sha256(entropy_bytes).digest())
    return checksum_bits == hash_bits[:checksum_len]

for target_len in [12, 15, 18, 21, 24]:
    found = [False]

    def dfs(prefix, used_words, used_bytes):
        if found[0]:
            return
        if used_words == target_len:
            if bip39_checksum_ok(prefix):
                phrase = ' '.join(prefix)
                addr = derive_octra_address_from_mnemonic(phrase)
                print('FOUND', target_len, phrase, addr)
                found[0] = True
            return
        for w in short_words:
            w_bytes = len(w.encode('utf-8'))
            extra = w_bytes + (1 if used_words > 0 else 0)
            if used_bytes + extra > 45:
                continue
            prefix.append(w)
            dfs(prefix, used_words + 1, used_bytes + extra)
            prefix.pop()
            if found[0]:
                return

    dfs([], 0, 0)
    if not found[0]:
        print('none for', target_len)
