#!/usr/bin/env python3
"""Перебор PSK для IKEv1 Aggressive по маске."""
import argparse
import hashlib
import hmac
import itertools
import sys
import time

ALPHA = {
    "a": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "d": "0123456789",
    "l": "abcdefghijklmnopqrstuvwxyz",
    "u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
}


def prf(alg, key, data):
    return hmac.new(key, data, alg).digest()


def load(path):
    f = open(path).read().strip().split("*")
    if len(f) != 9:
        sys.exit("need 9 fields")
    ni, nr, gx, gy, ci, cr, sai, idr, h = (bytes.fromhex(x) for x in f)
    alg = "md5" if len(h) == 16 else "sha1"
    return alg, ni + nr, gy + gx + cr + ci + sai + idr, h


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-m", "--mask", required=True)
    p.add_argument("file")
    a = p.parse_args()

    alg, nonces, tail, target = load(a.file)
    alph = [ALPHA[c] for c in a.mask]
    total = 1
    for x in alph:
        total *= len(x)

    print(f"alg={alg.upper()} mask={a.mask} total={total}")
    t0 = time.time()

    for i, combo in enumerate(itertools.product(*alph), 1):
        cand = "".join(combo).encode()
        sk = prf(alg, cand, nonces)
        if prf(alg, sk, tail) == target:
            print(f"FOUND {cand.decode()!r} ({i} tries, {time.time()-t0:.1f}s)")
            return
        if i % max(1, total // 10) == 0:
            print(f"  {i/total*100:.0f}%", file=sys.stderr)

    print("not found")


if __name__ == "__main__":
    main()
