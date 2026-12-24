#!/usr/bin/env python3
"""Regression check for the Sequentia anchored-block-header parser.

Mirrors the exact parse in bitcoin/block.c (bitcoin_block_from_hex) for a chain
with has_anchor_header and pos_finality_height (265500 on sequentia-testnet):
version, prev, merkle, time, block_height, then the Bitcoin anchor
(anchor_height u32 + anchor_hash 32 bytes), then the Elements legacy proof
(challenge is hashed, solution is not), and from pos_finality_height onward the
unhashed pos_witness (canonical CompactSize 0 or 114 bytes). The block hash is
double-SHA256 over version..challenge, reversed for display.

Vectors: live Sequentia testnet blocks 1000 (pre-activation), 265500
(activation height, round 1 -> 114-byte pos_witness), and 265501 (round 0 ->
0-byte pos_witness). Run: python3 verify_block_parse.py
"""
import hashlib
import sys

POS_FINALITY_HEIGHT = 265500

# Raw header of testnet block 1000 through the challenge (solution truncated; it
# is not part of the hash). Captured from `elements-cli -chain=test getblock <h> 0`.
BLOCK1000_HEADER = (
    "000000200cd22735fd965687db0a7aa84b02443761ff39453cbe22d8ded0cb7233e238b5"
    "e0a0c052d2b1028dbf8dc5bcd1969572f0feffa544098e8b764266a7f226f87f"
    "72d3376a"          # time
    "e8030000"          # block_height = 1000
    "94260200"          # anchor_height = 140948
    "fcc15218012013e5cc136400c1397b3ad8c3a44eab4a63cfaf48880000000000"  # anchor_hash (LE)
    "23"                # challenge varint length = 35
    "522102ff7d3b107ec6954c917686d18c4271d003ae828eadae890a9fab97c2837fa336"  # challenge (35 bytes)
)

# Live testnet block 265500 through tx count (round 1 -> 114-byte pos_witness, 3 txs).
BLOCK265500_HEADER = (
    "0000002093f42d8a90b187469e2f1bba3aeec26744181d87b191ae5a9f103ef2562a0da0"
    "afee7b81f1753f211232162d9af4883f0ca3afd17196b4ac70737b5bcd2cc1d0"
    "39122b6b"          # time
    "1c0d0400"          # block_height = 265500
    "818f0200"          # anchor_height = 167809
    "015832d5d8f12d16b1789fcbb50f41237c5b2939a85056aeffaeda0e00000000"  # anchor_hash (LE)
    "235221026ae9311ddfc97c4b3de9e93b290957b24aa955e20a7e77e4da40d8a04e2d2da2"
    "b24630440220775fa7577a1f7390c40a710293783ab508611dbd96f3053e9029392ffc87"
    "eb6a0220710bd5598dd544edfb745e37c9186f0504c5fb92a6bf5dee833521119acb5388"
    "04010000004c608620b2176043f5e04080406b61dc2161305450c7452c23b4c31a9ba265"
    "8fe3e089f3d002361a393641d471cad8e201110ebe4e9e4ca307372e77eb8debaa682f9b"
    "18068da85b1bda2807c4cad41147ad10336645438034392088bd36f7ecd6a4021d0f60"
    "72030161c55b3c97ba1375497be5d91c2716f409efdf45c7358a2b2cb75f554df6c603ec"
    "deacb9531954280f61ca54609310430a2539ac68112768bb1a85f0328c011bda68c9c4e6"
    "aff55da2a1b4f87b111f9b123ae553b3e16c9e8c6087048c1ff37f4b1f37b751b5eb0cf6"
    "9eeb158caf9fd3"    # pos_witness (0x72 + 114 bytes)
    "03"                # num_tx = 3
)

# Live testnet block 265501 through tx count (round 0 -> 0-byte pos_witness, 29 txs).
BLOCK265501_HEADER = (
    "00000020aeafade40311332895a7df8b1dd34e7bda024ad1d1f572aa0784cd9cb78dbb52"
    "f6e1e997e7289dca3af8c551bc6be825fbbe625068c5a854c4855b9ae7fa3444"
    "75122b6b"          # time
    "1d0d0400"          # block_height = 265501
    "818f0200"          # anchor_height = 167809
    "015832d5d8f12d16b1789fcbb50f41237c5b2939a85056aeffaeda0e00000000"  # anchor_hash (LE)
    "23522103115c16d8063ef5ada86d11838da79326c7d43b204f0e7be57b01538fe72e0359"
    "b346304402200743adc2352e664ed15b257437cdae9f97ed706a233184c0dc762969cdef"
    "24200220770e0c92845a61339e58a2035a6d45a2f77570edc0a1d458da97edaf29e83e36"
    "04000000004c608a89f1b672e687e5ad3002b1093df5d7eab43ebd785a59e90c7c14d0a5"
    "1cb3c3ea6c8b5cc10d8a4e9252daa467f17967192386507b9992de6f26a7a04849c9edc3"
    "e878e5d30f0cf2b1426883550afd90cfde8f6fa46880fbca5f93e2479c438602bf1f0115"
    "00"                # pos_witness (0 bytes)
    "1d"                # num_tx = 29
)

VECTORS = [
    ("block 1000", BLOCK1000_HEADER, 1000, 140948,
     "00000000008848afcf634aab4ea4c3d83a7b39c1006413cce51320011852c1fc",
     "5af2c678a64524c9864e39d0c0cd729fea475feb2e6d322df1017560887bd2ce",
     None, None),
    ("block 265500", BLOCK265500_HEADER, 265500, 167809,
     "000000000edaaeffae5650a839295b7c23410fb5cb9f78b1162df1d8d5325801",
     "52bb8db79ccd8407aa72f5d1d14a02da7b4ed31d8bdfa79528331103e4adafae",
     114, 3),
    ("block 265501", BLOCK265501_HEADER, 265501, 167809,
     "000000000edaaeffae5650a839295b7c23410fb5cb9f78b1162df1d8d5325801",
     "c42d8c1cfcbd09016b47ef8c5646946fc951f5ca675eaaafd10f7ac2aae5ca30",
     0, 29),
]


def read_varint(raw, off):
    n = raw[off]
    off += 1
    if n < 0xfd:
        return n, off
    if n == 0xfd:
        return int.from_bytes(raw[off:off + 2], "little"), off + 2
    if n == 0xfe:
        return int.from_bytes(raw[off:off + 4], "little"), off + 4
    return int.from_bytes(raw[off:off + 8], "little"), off + 8


def parse(h):
    raw = bytes.fromhex(h)
    off = 0

    def take(n):
        nonlocal off
        b = raw[off:off + n]
        assert len(b) == n
        off += n
        return b

    take(4)                                   # version
    take(32)                                  # prev
    take(32)                                  # merkle
    take(4)                                   # time
    height = int.from_bytes(take(4), "little")
    anchor_height = int.from_bytes(take(4), "little")
    anchor_hash = take(32)[::-1].hex()        # display order
    clen, off = read_varint(raw, off)         # challenge varint
    take(clen)                                # challenge (hashed); solution excluded
    hashed = raw[:off]
    blockhash = hashlib.sha256(hashlib.sha256(hashed).digest()).digest()[::-1].hex()

    pos_wit_len = None
    num_tx = None
    if off < len(raw):
        slen, off = read_varint(raw, off)     # solution (not hashed)
        take(slen)
        if height >= POS_FINALITY_HEIGHT:
            wit_start = off
            pos_wit_len, off = read_varint(raw, off)
            assert off - wit_start == 1 and pos_wit_len in (0, 114)
            take(pos_wit_len)
        num_tx, off = read_varint(raw, off)
        assert off == len(raw)

    return height, anchor_height, anchor_hash, len(hashed), blockhash, pos_wit_len, num_tx


def main():
    ok = True
    for (label, hdr, exp_height, exp_ah, exp_ahash, exp_hash,
         exp_witlen, exp_ntx) in VECTORS:
        height, anchor_height, anchor_hash, nbytes, blockhash, witlen, ntx = parse(hdr)
        print(f"[{label}]")
        for name, got, exp in (
            ("height", height, exp_height),
            ("anchor_height", anchor_height, exp_ah),
            ("anchor_hash", anchor_hash, exp_ahash),
            ("blockhash", blockhash, exp_hash),
            ("pos_witness_len", witlen, exp_witlen),
            ("num_tx", ntx, exp_ntx),
        ):
            status = "ok" if got == exp else "FAIL"
            if got != exp:
                ok = False
            print(f"  {name:16} {status}  got={got}")
        print(f"  bytes hashed = {nbytes}")
    print("PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
