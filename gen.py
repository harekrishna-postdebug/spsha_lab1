#!/usr/bin/env python3
"""Генератор задания IKEv1 Aggressive (PSK)."""
import argparse
import hashlib
import hmac

# Фиксированные параметры обмена (из контрольных данных)
NI  = bytes.fromhex("55eba8025a4de4cdd8dca07300bae6d75ba462eae63dc090dcaee66631f6e0ba")
NR  = bytes.fromhex("98ee50b00f35e1346dda8e8ae742a9f4b3dc1e5ec242237884c35a7574466168")
GX  = bytes.fromhex("de40799e1a91ef9cbab071e3976dbbc67121f2b3df60675f6d20cc970be18c23f68c43631e9d77f255ce90b2ae57ad3f07110e3c47bb8c3e2d142134999cb41175cf9a8d176ef4351645e1f615b204c29c34d3a813fc4fa94498f33f664027ac1e7d96cadca141ad6e8968d83b86918ddbe66ec9329480e476c751e974e8f36f")
GY  = bytes.fromhex("0f96edb340645cc37ccd603632271cc393bcd1a749efa40daa0a2ca4afe98293a3a06658234bafdb91e2a525f62ceb44c8c9ab415ad9be334ac6978cb9457b7a0da2ee75634541c43255bcbe3bae6d25401a7d430209f8736574611169305fe27ae1f78884f88564202159c521a59042a8272d63823d2f323a18e8f625a857ec")
CI  = bytes.fromhex("e7efb785d6d70a87aed6d592f3441a55")
CR  = bytes.fromhex("86f68e149cd35091f1dc098d3ad9abfe")
SAI = bytes.fromhex("940f147229b7c3c7e21ae7ed9501d64f")
IDR = bytes.fromhex("2693642aaa74e173d46de3f3965ee1d3")


def prf(alg, key, data):
    return hmac.new(key, data, alg).digest()


def hash_r(password, alg):
    skeyid = prf(alg, password.encode(), NI + NR)
    body = GY + GX + CR + CI + SAI + IDR
    return prf(alg, skeyid, body)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-m", "--mode", required=True, choices=("md5", "sha1"))
    p.add_argument("-p", "--password", required=True)
    p.add_argument("-o", "--output")
    a = p.parse_args()

    h = hash_r(a.password, a.mode)
    line = "*".join([
        NI.hex(), NR.hex(), GX.hex(), GY.hex(),
        CI.hex(), CR.hex(), SAI.hex(), IDR.hex(), h.hex(),
    ])

    if a.output:
        open(a.output, "w").write(line + "\n")
    else:
        print(line)


if __name__ == "__main__":
    main()
