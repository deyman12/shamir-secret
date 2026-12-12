"""Shamir secret sharing over GF(256), byte by byte.

Share format: base64 of
  magic "SS1" + threshold byte + x coordinate byte
  + y bytes (same length as the secret)
  + 4-byte SHA256 checksum of the secret
The checksum makes a wrong or corrupted share set
fail loudly instead of returning garbage.
"""
import base64
import hashlib
import secrets

# GF(256) with Rijndael polynomial x^8+x^4+x^3+x+1
EXP = [0] * 512
LOG = [0] * 256
_x = 1
for _i in range(255):
    EXP[_i] = _x
    LOG[_x] = _i
    _y = _x << 1
    if _y & 0x100:
        _y ^= 0x11B
    _x = _y ^ _x  # multiply by generator 3
for _i in range(255, 512):
    EXP[_i] = EXP[_i - 255]


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return EXP[LOG[a] + LOG[b]]


def _div(a: int, b: int) -> int:
    if a == 0:
        return 0
    return EXP[(LOG[a] - LOG[b]) % 255]


def split(secret: bytes, threshold: int,
          count: int) -> list:
    if not 2 <= threshold <= count <= 255:
        raise ValueError("need 2 <= threshold <= count "
                         "<= 255")
    if not secret:
        raise ValueError("empty secret")
    checksum = hashlib.sha256(secret).digest()[:4]
    # one random polynomial per secret byte
    coeffs = [[secret[i]] + [secrets.randbelow(256)
                             for _ in range(threshold - 1)]
              for i in range(len(secret))]
    shares = []
    for x in range(1, count + 1):
        y = bytes(
            _eval(coeffs[i], x)
            for i in range(len(secret)))
        raw = b"SS1" + bytes([threshold, x]) + y + checksum
        shares.append(base64.b64encode(raw).decode())
    return shares


def _eval(coeffs: list, x: int) -> int:
    result = 0
    for coeff in reversed(coeffs):
        result = _mul(result, x) ^ coeff
    return result


def combine(shares: list) -> bytes:
    parsed = []
    for share in shares:
        try:
            raw = base64.b64decode(share.strip())
        except Exception:
            raise ValueError("share is not base64")
        if raw[:3] != b"SS1" or len(raw) < 10:
            raise ValueError("not an SS1 share")
        parsed.append((raw[3], raw[4], raw[5:-4],
                       raw[-4:]))
    threshold = parsed[0][0]
    if any(p[0] != threshold for p in parsed):
        raise ValueError("shares from different splits")
    if len(parsed) < threshold:
        raise ValueError(f"need {threshold} shares, "
                         f"got {len(parsed)}")
    xs = [p[1] for p in parsed]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share")
    length = len(parsed[0][2])
    secret = bytearray()
    for i in range(length):
        value = 0
        for j, (_, x, y, _) in enumerate(parsed):
            numerator, denominator = 1, 1
            for m, (_, x_m, _, _) in enumerate(parsed):
                if m == j:
                    continue
                numerator = _mul(numerator, x_m)
                denominator = _mul(denominator, x ^ x_m)
            value ^= _mul(y[i], _div(numerator,
                                     denominator))
        secret.append(value)
    if hashlib.sha256(bytes(secret)).digest()[:4] != \
            parsed[0][3]:
        raise ValueError("checksum mismatch: wrong or "
                         "corrupted shares")
    return bytes(secret)
