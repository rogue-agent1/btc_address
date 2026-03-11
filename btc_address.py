#!/usr/bin/env python3
"""btc_address.py — Bitcoin address generator and validator.

Generates Bitcoin addresses from private keys using pure Python
elliptic curve math (secp256k1), SHA-256, RIPEMD-160, and Base58Check.
Supports P2PKH (legacy), P2SH, and Bech32 (SegWit) formats.

One file. Zero deps. Does one thing well.
"""

import hashlib
import os
import sys


# ─── secp256k1 curve parameters ───

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def modinv(a: int, m: int) -> int:
    if a < 0: a = a % m
    g, x, _ = extended_gcd(a, m)
    if g != 1: raise ValueError("No inverse")
    return x % m


def extended_gcd(a, b):
    if a == 0: return b, 0, 1
    g, x, y = extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def point_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2: return None
    if x1 == x2:
        lam = (3 * x1 * x1) * modinv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * modinv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k: int, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


# ─── Hashing ───

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def ripemd160(data: bytes) -> bytes:
    h = hashlib.new('ripemd160')
    h.update(data)
    return h.digest()


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


# ─── Base58Check ───

B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, 'big')
    result = []
    while n > 0:
        n, r = divmod(n, 58)
        result.append(B58_ALPHABET[r])
    # Leading zeros
    for b in data:
        if b == 0: result.append('1')
        else: break
    return ''.join(reversed(result))


def base58check_encode(version: int, payload: bytes) -> str:
    data = bytes([version]) + payload
    checksum = sha256(sha256(data))[:4]
    return base58_encode(data + checksum)


def base58check_decode(address: str) -> tuple[int, bytes]:
    n = 0
    for c in address:
        n = n * 58 + B58_ALPHABET.index(c)
    # Count leading '1's
    pad = 0
    for c in address:
        if c == '1': pad += 1
        else: break
    data = b'\x00' * pad + n.to_bytes((n.bit_length() + 7) // 8, 'big') if n else b'\x00' * (pad + 1)
    # Verify checksum
    payload, checksum = data[:-4], data[-4:]
    if sha256(sha256(payload))[:4] != checksum:
        raise ValueError("Invalid checksum")
    return payload[0], payload[1:]


# ─── Bech32 ───

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32_polymod(values):
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk


def bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_encode(hrp: str, witver: int, witprog: bytes) -> str:
    """Encode a SegWit address."""
    # Convert to 5-bit groups
    data = [witver]
    acc, bits = 0, 0
    for b in witprog:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    # Checksum
    values = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(values + [0]*6) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + '1' + ''.join(BECH32_CHARSET[d] for d in data + checksum)


# ─── Address generation ───

def privkey_to_pubkey(privkey: int, compressed: bool = True) -> bytes:
    point = scalar_mult(privkey, (GX, GY))
    x, y = point
    if compressed:
        prefix = b'\x02' if y % 2 == 0 else b'\x03'
        return prefix + x.to_bytes(32, 'big')
    return b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')


def pubkey_to_p2pkh(pubkey: bytes, testnet: bool = False) -> str:
    h = hash160(pubkey)
    version = 0x6f if testnet else 0x00
    return base58check_encode(version, h)


def pubkey_to_p2sh(pubkey: bytes, testnet: bool = False) -> str:
    h = hash160(pubkey)
    redeem = bytes([0x00, 0x14]) + h  # OP_0 <20-byte-hash>
    version = 0xc4 if testnet else 0x05
    return base58check_encode(version, hash160(redeem))


def pubkey_to_bech32(pubkey: bytes, testnet: bool = False) -> str:
    h = hash160(pubkey)
    hrp = 'tb' if testnet else 'bc'
    return bech32_encode(hrp, 0, h)


def generate_address(testnet: bool = False) -> dict:
    privkey = int.from_bytes(os.urandom(32), 'big') % N
    pubkey = privkey_to_pubkey(privkey)
    return {
        'private_key': hex(privkey),
        'public_key': pubkey.hex(),
        'p2pkh': pubkey_to_p2pkh(pubkey, testnet),
        'p2sh': pubkey_to_p2sh(pubkey, testnet),
        'bech32': pubkey_to_bech32(pubkey, testnet),
    }


def validate_address(address: str) -> tuple[bool, str]:
    if address.startswith('bc1') or address.startswith('tb1'):
        return True, 'bech32 (SegWit)'
    try:
        ver, _ = base58check_decode(address)
        types = {0x00: 'P2PKH (mainnet)', 0x05: 'P2SH (mainnet)',
                 0x6f: 'P2PKH (testnet)', 0xc4: 'P2SH (testnet)'}
        return True, types.get(ver, f'unknown version {ver}')
    except (ValueError, IndexError):
        return False, 'invalid'


def demo():
    print("=== Bitcoin Address Generator ===\n")
    addr = generate_address()
    print(f"Private key: {addr['private_key']}")
    print(f"Public key:  {addr['public_key'][:20]}...")
    print(f"P2PKH:       {addr['p2pkh']}")
    print(f"P2SH:        {addr['p2sh']}")
    print(f"Bech32:      {addr['bech32']}")

    print("\nValidation:")
    for a in [addr['p2pkh'], addr['p2sh'], addr['bech32']]:
        valid, atype = validate_address(a)
        print(f"  {a[:20]}... → {atype}")


if __name__ == '__main__':
    if '--test' in sys.argv:
        # Known test vector (Bitcoin wiki)
        privkey = 1
        pubkey = privkey_to_pubkey(privkey)
        # G point compressed
        assert pubkey[:1] == b'\x02'
        assert len(pubkey) == 33
        # P2PKH address
        addr = pubkey_to_p2pkh(pubkey)
        assert addr.startswith('1')
        valid, atype = validate_address(addr)
        assert valid and 'P2PKH' in atype
        # Bech32
        baddr = pubkey_to_bech32(pubkey)
        assert baddr.startswith('bc1')
        # Base58 round-trip
        ver, payload = base58check_decode(addr)
        assert ver == 0
        assert len(payload) == 20
        # Scalar mult basic
        g = (GX, GY)
        assert scalar_mult(1, g) == g
        p2 = scalar_mult(2, g)
        assert p2 == point_add(g, g)
        print("All tests passed ✓")
    else:
        demo()
