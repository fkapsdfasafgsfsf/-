# sdes/sdes.py
"""
S-DES core implementation (pure python)
Includes:
- Permutations: P10, P8, IP, IP_INV, EP, P4
- SBoxes SBOX1, SBOX2
- Key scheduling (generate_subkeys)
- encrypt_byte / decrypt_byte (operate on 8-bit lists)
- encrypt_text / decrypt_text (operate on ASCII strings / hex representation)
- brute_force (try all 1024 keys)
"""

from typing import List, Tuple, Optional
import itertools

# --- Helper functions ---
def permute(bits: List[int], table: List[int]) -> List[int]:
    return [bits[i-1] for i in table]

def left_shift(bits: List[int], n: int) -> List[int]:
    return bits[n:] + bits[:n]

def bits_from_int(x: int, width: int) -> List[int]:
    return [(x >> (width-1-i)) & 1 for i in range(width)]

def int_from_bits(bits: List[int]) -> int:
    v = 0
    for b in bits:
        v = (v << 1) | (b & 1)
    return v

# --- Tables (from assignment) ---
P10 = [3,5,2,7,4,10,1,9,8,6]
P8  = [6,3,7,4,8,5,10,9]
IP  = [2,6,3,1,4,8,5,7]
IP_INV = [4,1,3,5,7,2,8,6]
EP  = [4,1,2,3,2,3,4,1]
P4  = [2,4,3,1]

SBOX1 = [
    [1,0,3,2],
    [3,2,1,0],
    [0,2,1,3],
    [3,1,0,2]
]
SBOX2 = [
    [0,1,2,3],
    [2,3,1,0],
    [3,0,1,2],
    [2,1,0,3]
]

# --- Bit helpers ---
def split_bits(bits: List[int]) -> Tuple[List[int], List[int]]:
    half = len(bits)//2
    return bits[:half], bits[half:]

def sbox_lookup(sbox, b4: List[int]) -> List[int]:
    # b4: [b0,b1,b2,b3] (4 bits)
    row = (b4[0] << 1) | b4[3]
    col = (b4[1] << 1) | b4[2]
    val = sbox[row][col]
    return [(val >> 1) & 1, val & 1]

def f_function(right: List[int], subkey: List[int]) -> List[int]:
    expanded = permute(right, EP)                # 8 bits
    xored = [a ^ b for a,b in zip(expanded, subkey)]
    left4, right4 = xored[:4], xored[4:]
    s1 = sbox_lookup(SBOX1, left4)
    s2 = sbox_lookup(SBOX2, right4)
    combined = s1 + s2
    return permute(combined, P4)

def fk(bits8: List[int], subkey: List[int]) -> List[int]:
    left, right = split_bits(bits8)
    f_out = f_function(right, subkey)
    new_left = [l ^ f for l,f in zip(left, f_out)]
    return new_left + right

def switch_halves(bits8: List[int]) -> List[int]:
    a,b = split_bits(bits8)
    return b + a

# --- Key schedule ---
def generate_subkeys(key10: List[int]) -> Tuple[List[int],List[int]]:
    if len(key10) != 10:
        raise ValueError("key10 length must be 10 bits")
    p10 = permute(key10, P10)
    left, right = p10[:5], p10[5:]
    # left shift 1
    ls1_left = left_shift(left, 1)
    ls1_right = left_shift(right, 1)
    k1 = permute(ls1_left + ls1_right, P8)
    # left shift 2 (from ls1)
    ls2_left = left_shift(ls1_left, 2)
    ls2_right = left_shift(ls1_right, 2)
    k2 = permute(ls2_left + ls2_right, P8)
    return k1, k2

# --- Encrypt / Decrypt a single 8-bit block (list of 8 bits) ---
def encrypt_byte(plain8: List[int], k1: List[int], k2: List[int]) -> List[int]:
    ip = permute(plain8, IP)
    t1 = fk(ip, k1)
    t2 = switch_halves(t1)
    t3 = fk(t2, k2)
    cipher = permute(t3, IP_INV)
    return cipher

def decrypt_byte(cipher8: List[int], k1: List[int], k2: List[int]) -> List[int]:
    ip = permute(cipher8, IP)
    t1 = fk(ip, k2)
    t2 = switch_halves(t1)
    t3 = fk(t2, k1)
    plain = permute(t3, IP_INV)
    return plain

# --- High level functions for text/hex conversions ---
def str_to_bits8_list(s: str) -> List[List[int]]:
    out = []
    for ch in s:
        b = bits_from_int(ord(ch),8)
        out.append(b)
    return out

def bits8_list_to_str(lst: List[List[int]]) -> str:
    return ''.join(chr(int_from_bits(b)) for b in lst)

def parse_key10(key) -> List[int]:
    """
    Accept either:
    - 10-bit string '1010010010'
    - integer 0..1023
    - list of 10 bits
    """
    if isinstance(key, list):
        if len(key) != 10:
            raise ValueError("List key must be length 10")
        return [int(x)&1 for x in key]
    if isinstance(key, int):
        return bits_from_int(key, 10)
    ks = str(key).strip()
    if len(ks) == 10 and set(ks) <= {'0','1'}:
        return [int(c) for c in ks]
    raise ValueError("Key must be 10-bit string like '1010000010' or int 0..1023")

def encrypt_text(plaintext: str, key10) -> str:
    key_bits = parse_key10(key10)
    k1, k2 = generate_subkeys(key_bits)
    blocks = str_to_bits8_list(plaintext)
    cipher_blocks = [encrypt_byte(b,k1,k2) for b in blocks]
    return ''.join('{:02x}'.format(int_from_bits(b)) for b in cipher_blocks)

def decrypt_text(cipher_hex: str, key10) -> str:
    key_bits = parse_key10(key10)
    k1, k2 = generate_subkeys(key_bits)
    # split into bytes (two hex chars)
    hexs = [cipher_hex[i:i+2] for i in range(0,len(cipher_hex),2)]
    blocks = [bits_from_int(int(h,16),8) for h in hexs]
    plain_blocks = [decrypt_byte(b,k1,k2) for b in blocks]
    return bits8_list_to_str(plain_blocks)

# --- Brute force ---
def brute_force(plaintext: Optional[str], ciphertext_hex: Optional[str]) -> List[Tuple[str,str]]:
    """
    If plaintext and ciphertext_hex are given, will try keys and return keys that produce the same ciphertext.
    If only ciphertext_hex is given, will return all candidate plaintexts obtained by decrypting with each key.
    Returns list of tuples (key10_str, recovered_plain_or_hex).
    """
    results = []
    for k in range(1024):
        kstr = ''.join(str(b) for b in bits_from_int(k,10))
        kbits = bits_from_int(k,10)
        k1,k2 = generate_subkeys(kbits)
        if plaintext is not None and ciphertext_hex is not None:
            enc = ''.join('{:02x}'.format(int_from_bits(encrypt_byte(b,k1,k2))) for b in str_to_bits8_list(plaintext))
            if enc.lower() == ciphertext_hex.lower():
                results.append((kstr, plaintext))
        elif ciphertext_hex is not None:
            hexs = [ciphertext_hex[i:i+2] for i in range(0,len(ciphertext_hex),2)]
            blocks = [bits_from_int(int(h,16),8) for h in hexs]
            plain_blocks = [decrypt_byte(b,k1,k2) for b in blocks]
            try:
                s = bits8_list_to_str(plain_blocks)
                results.append((kstr, s))
            except Exception:
                results.append((kstr, ''.join('{:02x}'.format(int_from_bits(b)) for b in plain_blocks)))
        else:
            break
    return results

# --- Quick self-test when run directly ---
if __name__ == "__main__":
    example_key = "1010000010"
    msg = "A"
    print("Plain:", msg)
    c = encrypt_text(msg, example_key)
    print("Cipher(hex):", c)
    p = decrypt_text(c, example_key)
    print("Decrypted:", p)
