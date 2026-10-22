"""Wang/Naito MD4 message modification, migrated from the 2019 implementation.

The public wrappers below verify every returned collision with the independently
reviewed Set 4 MD4 implementation. Paper notation uses one-based bit numbers;
the implementation uses zero-based masks.
"""

from dataclasses import dataclass

from Python.entropy import Entropy, SecureEntropy
from Python.reliability import retry_budget
from Python.Set4.hashes import MD4 as REVIEWED_MD4
from Python.Set4.hashes import md4_digest_manual
from Python.Set7.md4_path_conditions import has_implemented_path

NAITO_SHIELD_MASK = ((1 << 15) - 1) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30)


def a3_target(raw: int, b2: int) -> int:
    """Force the first-round a3 path bits before inverse-solving message word 8."""
    target = raw | ((1 << 12) | (1 << 13) | (1 << 14) | (1 << 21))
    target &= ~((1 << 16) | (1 << 18) | (1 << 19) | (1 << 20))
    target ^= (target & (1 << 22)) ^ (b2 & (1 << 22))
    target ^= (target & (1 << 25)) ^ (b2 & (1 << 25))
    return target & 0xFFFFFFFF


def d3_target(raw: int, a3: int, *, multi: bool) -> int:
    """Force the first-round d3 path bits before inverse-solving message word 9."""
    target = raw & ~((1 << 16) | (1 << 19) | (1 << 22))
    target |= (1 << 12) | (1 << 13) | (1 << 14) | (1 << 20) | (1 << 21) | (1 << 25)
    target ^= (target & (1 << 29)) ^ (a3 & (1 << 29))
    if multi:
        target ^= (target & (1 << 15)) ^ (a3 & (1 << 15))
        target ^= (target & (1 << 18)) ^ (a3 & (1 << 18))
    return target & 0xFFFFFFFF


def c3_target(raw: int, d3: int, *, multi: bool, naito: bool) -> int:
    """Force the first-round c3 bits, including Naito's 19-bit shield."""
    target = raw & ~((1 << 19) | (1 << 20) | (1 << 21) | (1 << 22) | (1 << 25))
    target |= (1 << 16) | (1 << 29)
    target ^= (target ^ d3) & (1 << 31)
    if multi:
        target &= ~((1 << 15) | (1 << 18))
        if naito:
            target ^= (target ^ d3) & NAITO_SHIELD_MASK
    return target & 0xFFFFFFFF


def b3_target(raw: int, c3: int, *, multi: bool) -> int:
    """Force the first-round b3 bits before inverse-solving word 11."""
    target = raw | ((1 << 20) | (1 << 21) | (1 << 25))
    target &= ~((1 << 19) | (1 << 29) | (1 << 31))
    target ^= (target ^ c3) & (1 << 22)
    if multi:
        target |= (1 << 15) | (1 << 18) | (1 << 26) | (1 << 27)
        target &= ~(1 << 16)
    return target & 0xFFFFFFFF


def a4_target(raw: int, b3: int, *, multi: bool, naito: bool) -> int:
    """Force the first-round a4 bits and clear Naito's shield positions."""
    target = (raw | (1 << 29)) & ~((1 << 22) | (1 << 25) | (1 << 31))
    target ^= (target ^ b3) & ((1 << 26) | (1 << 28))
    if multi:
        target = (target | ((1 << 15) | (1 << 18))) & ~(1 << 16)
        if naito:
            target &= ~NAITO_SHIELD_MASK
    return target & 0xFFFFFFFF


class MD4:
    def __init__(self):
        self.x = [0] * 16
        self.dontInit = False
        self._dontPad = False
        self._bigEndian = False
        self.initialize()

    def initFromHashLen(self, h, blocks):
        self.a = int.from_bytes(h[:4], "little")
        self.b = int.from_bytes(h[4:8], "little")
        self.c = int.from_bytes(h[8:12], "little")
        self.d = int.from_bytes(h[12:], "little")
        self.bytesProcessed = blocks * 64
        self.dontInit = True

    def pad(message_array, priorBlocks=0):
        if priorBlocks < 0:
            raise ValueError("Prior MD4 block count must be nonnegative")
        r = len(message_array) % 64
        zeros = (55 - r) % 64
        return (
            message_array
            + bytes([0x80] + [0] * zeros)
            + (len(message_array) * 8 + priorBlocks * 64 * 8).to_bytes(8, "little")
        )

    def initialize(self):
        if not self.dontInit:
            self.a = 0x67452301
            self.b = 0xEFCDAB89
            self.c = 0x98BADCFE
            self.d = 0x10325476
            self.bytesProcessed = 0
        else:
            self.dontInit = False

    def computeHash(self, buffer):
        if buffer is None:
            return None
        self.hashCore(buffer, 0, len(buffer))
        res = self.hashFinal()
        self.initialize()
        return res

    def hashCore(self, array, offset, length):
        self.processMessage(array[offset : offset + length])

    def hashFinal(self):
        if not self._dontPad:
            self.processMessage(self.padding())
        res = (
            self.a.to_bytes(4, "big" if self._bigEndian else "little")
            + self.b.to_bytes(4, "big" if self._bigEndian else "little")
            + self.c.to_bytes(4, "big" if self._bigEndian else "little")
            + self.d.to_bytes(4, "big" if self._bigEndian else "little")
        )
        self.initialize()
        return res

    def processMessage(self, bytes):
        for b in bytes:
            c = self.bytesProcessed & 63
            i = c >> 2
            s = (c & 3) << 3
            self.x[i] = (self.x[i] & ~(255 << s)) | (b << s)
            if c == 63:
                self.process16WordBlock()
            self.bytesProcessed += 1

    def padding(self):
        zeros = (55 - self.bytesProcessed % 64) % 64
        return bytes(
            [0x80]
            + [0] * zeros
        ) + ((self.bytesProcessed << 3) & ((1 << 64) - 1)).to_bytes(8, "little")

    def process16WordBlock(self):
        aa, bb, cc, dd = self.a, self.b, self.c, self.d
        for k in [0, 4, 8, 12]:
            aa = MD4.round1Operation(aa, bb, cc, dd, self.x[k], 3)
            dd = MD4.round1Operation(dd, aa, bb, cc, self.x[k + 1], 7)
            cc = MD4.round1Operation(cc, dd, aa, bb, self.x[k + 2], 11)
            bb = MD4.round1Operation(bb, cc, dd, aa, self.x[k + 3], 19)
        for k in [0, 1, 2, 3]:
            aa = MD4.round2Operation(aa, bb, cc, dd, self.x[k], 3)
            dd = MD4.round2Operation(dd, aa, bb, cc, self.x[k + 4], 5)
            cc = MD4.round2Operation(cc, dd, aa, bb, self.x[k + 8], 9)
            bb = MD4.round2Operation(bb, cc, dd, aa, self.x[k + 12], 13)
        for k in [0, 2, 1, 3]:
            aa = MD4.round3Operation(aa, bb, cc, dd, self.x[k], 3)
            dd = MD4.round3Operation(dd, aa, bb, cc, self.x[k + 8], 9)
            cc = MD4.round3Operation(cc, dd, aa, bb, self.x[k + 4], 11)
            bb = MD4.round3Operation(bb, cc, dd, aa, self.x[k + 12], 15)
        self.a = (self.a + aa) & 0xFFFFFFFF
        self.b = (self.b + bb) & 0xFFFFFFFF
        self.c = (self.c + cc) & 0xFFFFFFFF
        self.d = (self.d + dd) & 0xFFFFFFFF

    def rol(value, numberOfBits):
        return ((value << numberOfBits) & 0xFFFFFFFF) | (value >> (32 - numberOfBits))

    def round1Operation(a, b, c, d, xk, s):
        return MD4.rol((a + ((b & c) | (~b & d)) + xk) & 0xFFFFFFFF, s)

    def round2Operation(a, b, c, d, xk, s):
        return MD4.rol(
            (a + ((b & c) | (b & d) | (c & d)) + xk + 0x5A827999) & 0xFFFFFFFF, s
        )

    def round3Operation(a, b, c, d, xk, s):
        return MD4.rol((a + (b ^ c ^ d) + xk + 0x6ED9EBA1) & 0xFFFFFFFF, s)

    def ror(value, numberOfBits):
        return (value >> numberOfBits) | ((value << (32 - numberOfBits)) & 0xFFFFFFFF)

    def unround1Operation(a, b, c, d, xk, s):
        return (MD4.ror(xk, s) - a - ((b & c) | (~b & d))) % 0x100000000

    def applyWangDifferential(bts):
        x = [0] * 16
        processed = 0
        for b in bts:
            i = processed >> 2
            s = (processed & 3) << 3
            x[i] = (x[i] & ~(255 << s)) | (b << s)
            if processed == 63:
                break
            processed += 1
        x[1] = (x[1] + (1 << 31)) & 0xFFFFFFFF
        x[2] = (x[2] + (1 << 31) - (1 << 28)) & 0xFFFFFFFF
        x[12] = (x[12] - (1 << 16)) & 0xFFFFFFFF
        return bytes(
            [
                item
                for sublist in [y.to_bytes(4, "little") for y in x]
                for item in sublist
            ]
        )

    def wangsAttack(bts, bMulti, bNaito, stage_observer=None):
        if len(bts) != 64:
            raise ValueError("Message modification requires one 64-byte block")
        if not bNaito:
            raise ValueError("Only the reviewed Naito-corrected modifier is supported")
        # Naito et al. improvements: Add two sufficient conditions b4,32 = c4,32 and a6,30 = 0 probability 1/4
        # Change the modification method of d5,19 so that both of d5,19 = a5,19 and c5,26 = d5,26 can be corrected probability 7/8
        # wrong correction of c5,29 probability 1/2
        # Change the modification method of c5,32 so that both of c5,32 = d5,32 and c6,32 = d6,32 + 1 can be corrected probability 3/4
        # satisfying condition in 3rd round probability 1/4
        x = [0] * 16
        processed = 0
        # padding can be added for short messages...
        # Enumerable.Repeat((byte)128, 1)
        # .Concat(Enumerable.Repeat((byte)0, (int)(((_bytesProcessed + 8) & 0x7fffffc0) + 55 - _bytesProcessed)))
        # .Concat(BitConverter.GetBytes((ulong)(_bytesProcessed << 3)))
        for b in bts:
            i = processed >> 2
            s = (processed & 3) << 3
            x[i] = (x[i] & ~(255 << s)) | (b << s)
            if processed == 63:
                break
            processed += 1

        # step 1 - weak message - single step rules 2^25
        a0 = 0x67452301
        b0 = 0xEFCDAB89
        c0 = 0x98BADCFE
        d0 = 0x10325476

        # a1,7 = b0,7
        a1 = MD4.round1Operation(a0, b0, c0, d0, x[0], 3)
        a1 ^= (a1 & (1 << 6)) ^ (b0 & (1 << 6))
        # extra condition to allow correcting d5,19 in 2nd round
        if bMulti and bNaito:
            a1 ^= (a1 & (1 << 13)) ^ (b0 & (1 << 13))
        x[0] = MD4.unround1Operation(a0, b0, c0, d0, a1, 3)

        # d1,7 = 0, d1,8 = a1,8, d1,11 = a1,11
        d1 = MD4.round1Operation(d0, a1, b0, c0, x[1], 7)
        d1 &= ~(1 << 6)
        d1 ^= (d1 & (1 << 7)) ^ (a1 & (1 << 7)) ^ (d1 & (1 << 10)) ^ (a1 & (1 << 10))
        # extra condition to allow correcting d5,19 in 2nd round
        if bMulti and bNaito:
            d1 &= ~(1 << 13)
        x[1] = MD4.unround1Operation(d0, a1, b0, c0, d1, 7)

        # c1,7 = 1, c1,8 = 1, c1,11 = 0, c1,26 = d1,26
        c1 = MD4.round1Operation(c0, d1, a1, b0, x[2], 11)
        c1 |= (1 << 6) | (1 << 7)
        c1 &= ~(1 << 10)
        c1 ^= (c1 & (1 << 25)) ^ (d1 & (1 << 25))
        # extra condition to allow correcting d5,19 in 2nd round
        if bMulti and bNaito:
            c1 &= ~(1 << 13)
        x[2] = MD4.unround1Operation(c0, d1, a1, b0, c1, 11)

        # b1,7 = 1, b1,8 = 0, b1,11 = 0, b1,26 = 0
        b1 = MD4.round1Operation(b0, c1, d1, a1, x[3], 19)
        b1 |= 1 << 6
        b1 &= ~((1 << 7) | (1 << 10) | (1 << 25))
        # extra condition to allow correcting d5,19 in 2nd round
        if bMulti and bNaito:
            b1 &= ~(1 << 13)
        # extra condition to allow correcting a6,29, a6,30, a6,32 in 2nd round
        if bMulti:
            b1 |= (1 << 0) | ((1 << 1) if bNaito else 0) | (1 << 3)
        x[3] = MD4.unround1Operation(b0, c1, d1, a1, b1, 19)

        # a2,8 = 1, a2,11 = 1, a2,26 = 0, a2,14 = b1,14
        a2 = MD4.round1Operation(a1, b1, c1, d1, x[4], 3)
        a2 |= (1 << 7) | (1 << 10)
        a2 &= ~(1 << 25)
        a2 ^= (a2 & (1 << 13)) ^ (b1 & (1 << 13))
        # extra condition to allow correcting c5,26, c5,27, c5,29, c5,31 in 2nd round
        if bMulti:
            a2 ^= (
                (a2 & (1 << (25 - 9)))
                ^ (b1 & (1 << (25 - 9)))
                ^ (a2 & (1 << (26 - 9)))
                ^ (b1 & (1 << (26 - 9)))
                ^ (
                    (a2 & (1 << (30 - 9))) ^ (b1 & (1 << (30 - 9)))
                    if bNaito
                    else (a2 & (1 << (28 - 9)))
                    ^ (b1 & (1 << (28 - 9)))
                    ^ (a2 & (1 << (31 - 9)))
                    ^ (b1 & (1 << (31 - 9)))
                )
            )
        x[4] = MD4.unround1Operation(a1, b1, c1, d1, a2, 3)

        # d2,14 = 0, d2,19 = a2,19, d2,20 = a2,20, d2,21 = a2,21, d2,22 = a2,22, d2,26 = 1
        d2 = MD4.round1Operation(d1, a2, b1, c1, x[5], 7)
        d2 &= ~(1 << 13)
        d2 |= 1 << 25
        d2 ^= (
            (d2 & (1 << 18))
            ^ (a2 & (1 << 18))
            ^ (d2 & (1 << 19))
            ^ (a2 & (1 << 19))
            ^ (d2 & (1 << 20))
            ^ (a2 & (1 << 20))
            ^ (d2 & (1 << 21))
            ^ (a2 & (1 << 21))
        )
        # extra condition to allow correcting c5,26, c5,27, c5,29, c5,31 in 2nd round
        # (d2 & (1 << 19)) ^ (a2 & (1 << 19)) conflicts with (1 << (28 - 9))
        # if (bMulti) d2 &= ~((1 << (25 - 9)) | (1 << (26 - 9)) | (0 if bNaito else (1 << (28 - 9)) | (1 << (31 - 9))))
        if bMulti:
            d2 &= ~(
                (1 << (25 - 9)) | (1 << (26 - 9)) | (0 if bNaito else (1 << (31 - 9)))
            )
        # extra condition to allow correcting c6,32 in 2nd round
        # (1 << (31 - 9)) conflicts with (d2 & (1 << 22)) ^ (a2 & (1 << 22))
        # unfortunately not knowing whether to correct for c5,32 or d2,32 makes a 3/8 chance of failure not 1/4 because of the additional case of when d2,23!=a2,23
        if bMulti and bNaito:
            d2 ^= (d2 & (1 << 22)) ^ (a2 & (1 << 22))
        x[5] = MD4.unround1Operation(d1, a2, b1, c1, d2, 7)

        # c2,13 = d2,13, c2,14 = 0, c2,15 = d2,15, c2,19 = 0, c2,20 = 0, c2,21 = 1, c2,22 = 0
        c2 = MD4.round1Operation(c1, d2, a2, b1, x[6], 11)
        c2 &= ~((1 << 13) | (1 << 18) | (1 << 19) | (1 << 21))
        c2 |= 1 << 20
        c2 ^= (c2 & (1 << 12)) ^ (d2 & (1 << 12)) ^ (c2 & (1 << 14)) ^ (d2 & (1 << 14))
        # extra condition to allow correcting c5,26, c5,27, c5,29, c5,31 in 2nd round
        if bMulti:
            c2 &= ~(
                (1 << (25 - 9))
                | (1 << (26 - 9))
                | (0 if bNaito else (1 << (28 - 9)) | (1 << (31 - 9)))
            )
        # extra condition to allow correcting c6,32 in 2nd round
        if bMulti:
            c2 &= ~(1 << 22)
        x[6] = MD4.unround1Operation(c1, d2, a2, b1, c2, 11)

        # b2,13 = 1, b2,14 = 1, b2,15 = 0, b2,17 = c2,17, b2,19 = 0, b2,20 = 0, b2,21 = 0, b2,22 = 0
        b2 = MD4.round1Operation(b1, c2, d2, a2, x[7], 19)
        b2 |= (1 << 12) | (1 << 13)
        b2 &= ~((1 << 14) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21))
        b2 ^= (b2 & (1 << 16)) ^ (c2 & (1 << 16))
        # extra condition to allow correcting c5,26, c5,27, c5,29, c5,31 in 2nd round
        # (b2 & (1 << 16)) ^ (c2 & (1 << 16)) conflicts with (1 << (25 - 9))
        if bMulti:
            b2 &= ~(
                (1 << (25 - 9))
                | (1 << (26 - 9))
                | (0 if bNaito else (1 << (28 - 9)) | (1 << (31 - 9)))
            )
        # extra condition to allow correcting d6,29 in 2nd round
        if bMulti:
            b2 |= 1 << 30
        # extra condition to allow correcting c6,32 in 2nd round
        if bMulti:
            b2 &= ~(1 << 22)
        x[7] = MD4.unround1Operation(b1, c2, d2, a2, b2, 19)

        # a3,13 = 1, a3,14 = 1, a3,15 = 1, a3,17 = 0, a3,19 = 0, a3,20 = 0, a3,21 = 0, a3,23 = b2,23, a3,22 = 1, a3,26 = b2,26
        a3 = a3_target(MD4.round1Operation(a2, b2, c2, d2, x[8], 3), b2)
        x[8] = MD4.unround1Operation(a2, b2, c2, d2, a3, 3)

        # d3,13 = 1, d3,14 = 1, d3,15 = 1, d3,17 = 0, d3,20 = 0, d3,21 = 1, d3,22 = 1, d3,23 = 0, d3,26 = 1, d3,30 = a3,30
        d3 = d3_target(MD4.round1Operation(d2, a3, b2, c2, x[9], 7), a3, multi=bMulti)
        x[9] = MD4.unround1Operation(d2, a3, b2, c2, d3, 7)

        # c3,17 = 1, c3,20 = 0, c3,21 = 0, c3,22 = 0, c3,23 = 0, c3,26 = 0, c3,30 = 1, c3,32 = d3,32
        c3 = c3_target(
            MD4.round1Operation(c2, d3, a3, b2, x[10], 11),
            d3,
            multi=bMulti,
            naito=bNaito,
        )
        x[10] = MD4.unround1Operation(c2, d3, a3, b2, c3, 11)

        # b3 uses 7 + 5 = 12 not 13 but b3,29 comes from a4,29 and d4,29 - b3,16, b3,17, b3,19, b3,20, b3,21, b3,22, b3,23, b3,26, b3,27, b3,28, b3,29, b3,30, b3,32
        # b3,20 = 0, b3,21 = 1, b3,22 = 1, b3,23 = c3,23, b3,26 = 1, b3,30 = 0, b3,32 = 0
        b3 = b3_target(MD4.round1Operation(b2, c3, d3, a3, x[11], 19), c3, multi=bMulti)
        x[11] = MD4.unround1Operation(b2, c3, d3, a3, b3, 19)

        # a4,23 = 0, a4,26 = 0, a4,27 = b3,27, a4,29 = b3,29, a4,30 = 1, a4,32 = 0
        a4 = a4_target(
            MD4.round1Operation(a3, b3, c3, d3, x[12], 3),
            b3,
            multi=bMulti,
            naito=bNaito,
        )
        x[12] = MD4.unround1Operation(a3, b3, c3, d3, a4, 3)

        # d4,23 = 0, d4,26 = 0, d4,27 = 1, d4,29 = 1, d4,30 = 0, d4,32 = 1
        d4 = MD4.round1Operation(d3, a4, b3, c3, x[13], 7)
        d4 &= ~((1 << 22) | (1 << 25) | (1 << 29))
        d4 |= (1 << 26) | (1 << 28) | (1 << 31)
        # extra condition to allow correcting c5,29, c5,32 in 2nd round
        if bMulti and bNaito:
            d4 ^= (
                (d4 & (1 << 19))
                ^ (a4 & (1 << 19))
                ^ (d4 & (1 << 21))
                ^ (a4 & (1 << 21))
            )
        # extra condition to allow correcting b5,30 in 2nd round
        if bMulti:
            d4 |= 1 << 16
        # extra conditions to allow 3rd round corrections in x[11]
        # if (bMulti and bNaito) d4 &= ~((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30))
        if bMulti and bNaito:
            d4 |= NAITO_SHIELD_MASK
        x[13] = MD4.unround1Operation(d3, a4, b3, c3, d4, 7)

        # c4,19 = d4,19, c4,23 = 1, c4,26 = 1, c4,27 = 0, c4,29 = 0, c4,30 = 0
        c4 = MD4.round1Operation(c3, d4, a4, b3, x[14], 11)
        c4 &= ~((1 << 26) | (1 << 28) | (1 << 29))
        c4 |= (1 << 22) | (1 << 25)
        c4 ^= (c4 & (1 << 18)) ^ (d4 & (1 << 18))
        # extra condition to allow correcting c5,29, c5,32 in 2nd round
        if bMulti and bNaito:
            c4 &= ~((1 << 19) | (1 << 21))
        x[14] = MD4.unround1Operation(c3, d4, a4, b3, c4, 11)

        # b4,19 = 0, b4,26 = c4,26 = 1, b4,27 = 1, b4,29 = 1, b4,30 = 0
        b4 = MD4.round1Operation(b3, c4, d4, a4, x[15], 19)
        b4 |= (1 << 25) | (1 << 26) | (1 << 28)
        b4 &= ~((1 << 18) | (1 << 29))
        b4 ^= (b4 & (1 << 25)) ^ (c4 & (1 << 25))
        # newly discovered condition: b4,32 = c4,32
        if bNaito:
            b4 ^= (b4 & (1 << 31)) ^ (c4 & (1 << 31))
        # extra condition to allow correcting c5,29, c5,32 in 2nd round
        if bMulti and bNaito:
            b4 ^= (
                (b4 & (1 << 19))
                ^ (d4 & (1 << 19))
                ^ (b4 & (1 << 21))
                ^ (d4 & (1 << 21))
            )
        x[15] = MD4.unround1Operation(b3, c4, d4, a4, b4, 19)
        if stage_observer is not None:
            stage_observer("first_round", b"".join(word.to_bytes(4, "little") for word in x))
        # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
        #  raise ValueError

        if not bMulti:
            return bytes(
                [
                    item
                    for sublist in [y.to_bytes(4, "little") for y in x]
                    for item in sublist
                ]
            )

        # round/step 2 and 3 - multi-step modification
        # must not "stomp" on the first round conditions
        saveX = x[:]
        n = 0
        for _ in range(1):
            if not bNaito and n != 0:
                # return None
                x = saveX[:]
                a1 = MD4.round1Operation(a0, b0, c0, d0, x[0], 3)
                d1 = MD4.round1Operation(d0, a1, b0, c0, x[1], 7)
                c1 = MD4.round1Operation(c0, d1, a1, b0, x[2], 11)
                b1 = MD4.round1Operation(b0, c1, d1, a1, x[3], 19)
                a2 = MD4.round1Operation(a1, b1, c1, d1, x[4], 3)
                d2 = MD4.round1Operation(d1, a2, b1, c1, x[5], 7)
                c2 = MD4.round1Operation(c1, d2, a2, b1, x[6], 11)
                b2 = MD4.round1Operation(b1, c2, d2, a2, x[7], 19)
                a3 = MD4.round1Operation(a2, b2, c2, d2, x[8], 3)
                d3 = MD4.round1Operation(d2, a3, b2, c2, x[9], 7)
                c3 = MD4.round1Operation(c2, d3, a3, b2, x[10], 11)
                b3 = MD4.round1Operation(b2, c3, d3, a3, x[11], 19)
                a4 = MD4.round1Operation(a3, b3, c3, d3, x[12], 3)
                d4 = MD4.round1Operation(d3, a4, b3, c3, x[13], 7)
                x[14] ^= n & 0xFFFFFFFF
                x[15] ^= (
                    n >> 32
                )  # deliberate as we need to try to solve b4 condition without waiting 0xFFFFFFFF iterations
                # c4,19 = d4,19, c4,23 = 1, c4,26 = 1, c4,27 = 0, c4,29 = 0, c4,30 = 0
                c4 = MD4.round1Operation(c3, d4, a4, b3, x[14], 11)
                c4 &= ~((1 << 26) | (1 << 28) | (1 << 29))
                c4 |= (1 << 22) | (1 << 25)
                c4 ^= (c4 & (1 << 18)) ^ (d4 & (1 << 18))
                # extra condition to allow correcting c5,29, c5,32 in 2nd round
                # if (bMulti and bNaito) c4 &= ~((1 << 19) | (1 << 21))
                x[14] = MD4.unround1Operation(c3, d4, a4, b3, c4, 11)

                # b4,19 = 0, b4,26 = c4,26 = 1, b4,27 = 1, b4,29 = 1, b4,30 = 0
                b4 = MD4.round1Operation(b3, c4, d4, a4, x[15], 19)
                b4 |= (1 << 25) | (1 << 26) | (1 << 28)
                b4 &= ~((1 << 18) | (1 << 29))
                b4 ^= (b4 & (1 << 25)) ^ (c4 & (1 << 25))
                # newly discovered condition: b4,32 = c4,32
                # if (bNaito) b4 ^= (b4 & (1 << 31)) ^ (c4 & (1 << 31))
                # extra condition to allow correcting c5,29, c5,32 in 2nd round
                # if (bMulti and bNaito): b4 ^= (b4 & (1 << 19)) ^ (d4 & (1 << 19)) ^ (b4 & (1 << 21)) ^ (d4 & (1 << 21))
                x[15] = MD4.unround1Operation(b3, c4, d4, a4, b4, 19)
                # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
                #  raise ValueError
            if not bNaito:
                n += 1
                if n == 0:
                    return None  # nothing found after 2^64 search...
            # a5,19 = c4,19, a5,26 = 1, a5,27 = 0, a5,29 = 1, a5,32 = 1
            # must do these in exact order as arithmetic over and underflows must be handled
            a5 = MD4.round2Operation(a4, b4, c4, d4, x[0], 3)
            # d5 = MD4.round2Operation(d4, a5, b4, c4, x[4], 5)
            # c5 = MD4.round2Operation(c4, d5, a5, b4, x[8], 9)
            # b5 = MD4.round2Operation(b4, c5, d5, a5, x[12], 13)
            # a6 = MD4.round2Operation(a5, b5, c5, d5, x[1], 3)
            # d6 = MD4.round2Operation(d5, a6, b5, c5, x[5], 5)
            # c6 = MD4.round2Operation(c5, d6, a6, b5, x[9], 9)
            # b6 = MD4.round2Operation(b5, c6, d6, a6, x[13], 13)
            # a7 = MD4.round2Operation(a6, b6, c6, d6, x[2], 3)
            # d7 = MD4.round2Operation(d6, a7, b6, c6, x[6], 5)
            # c7 = MD4.round2Operation(c6, d7, a7, b6, x[10], 9)
            # b7 = MD4.round2Operation(b6, c7, d7, a7, x[14], 13)
            # a8 = MD4.round2Operation(a7, b7, c7, d7, x[3], 3)
            # d8 = MD4.round2Operation(d7, a8, b7, c7, x[7], 5)
            # c8 = MD4.round2Operation(c7, d8, a8, b7, x[11], 9)
            # b8 = MD4.round2Operation(b7, c8, d8, a8, x[15], 13)

            a5mods = [18, 19, 21, 25, 26, 28, 31] if bNaito else [18, 25, 26, 28, 31]
            for i in a5mods:
                if (
                    i == 18
                    and (a5 & (1 << 18)) == (c4 & (1 << 18))
                    or i == 19
                    and (a5 & (1 << 19))
                    == (
                        b4 & (1 << 19)
                    )  # extra conditions to allow correcting c5,29, c5,32
                    or i == 21
                    and (a5 & (1 << 21)) == (b4 & (1 << 21))
                    or i == 25
                    and (a5 & (1 << 25)) != 0
                    or i == 26
                    and (a5 & (1 << 26)) == 0
                    or i == 28
                    and (a5 & (1 << 28)) != 0
                    or i == 31
                    and (a5 & (1 << 31)) != 0
                ):
                    continue
                x[0] = (
                    x[0] + (1 << (i - 3))
                    if ((a1 & (1 << i)) == 0)
                    else x[0] - (1 << (i - 3))
                ) % 0x100000000
                a1 = MD4.round1Operation(a0, b0, c0, d0, x[0], 3)
                x[1] = MD4.unround1Operation(d0, a1, b0, c0, d1, 7)
                x[2] = MD4.unround1Operation(c0, d1, a1, b0, c1, 11)
                x[3] = MD4.unround1Operation(b0, c1, d1, a1, b1, 19)
                x[4] = MD4.unround1Operation(a1, b1, c1, d1, a2, 3)
                a5 = MD4.round2Operation(a4, b4, c4, d4, x[0], 3)
                # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
                #  raise ValueError
            # if (not MD4.verifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 1)):
            #  raise ValueError

            # d5,19 = a5,19, d5,26 = b4,26, d5,27 = b4,27, d5,29 = b4,29, d5,32 = b4,32
            if stage_observer is not None:
                stage_observer("after_a5", b"".join(word.to_bytes(4, "little") for word in x))
            d5 = MD4.round2Operation(d4, a5, b4, c4, x[4], 5)
            d5mods = [18, 25, 26, 28, 31]
            for i in d5mods:
                if (
                    i == 18
                    and (d5 & (1 << 18)) == (a5 & (1 << 18))
                    or i == 25
                    and (d5 & (1 << 25)) == (b4 & (1 << 25))
                    or i == 26
                    and (d5 & (1 << 26)) == (b4 & (1 << 26))
                    or i == 28
                    and (d5 & (1 << 28)) == (b4 & (1 << 28))
                    or i == 31
                    and (d5 & (1 << 31)) == (b4 & (1 << 31))
                ):
                    continue
                if bNaito and i == 18:
                    mask = 1 << 13
                    if (
                        (a1 & mask) != (b0 & mask)
                        or (c1 & mask) != 0
                        or (b1 & mask) != 0
                    ):
                        return None
                    old_d1, old_d5 = d1, d5
                    direction = 1 if (d1 & mask) == 0 else -1
                    x[1] = (x[1] + direction * (1 << 6)) & 0xFFFFFFFF
                    d1 = MD4.round1Operation(d0, a1, b0, c0, x[1], 7)
                    x[4] = (x[4] - direction * mask) & 0xFFFFFFFF
                    x[5] = (x[5] - direction * mask) & 0xFFFFFFFF
                    if (
                        d1 ^ old_d1 != mask
                        or MD4.round1Operation(c0, d1, a1, b0, x[2], 11) != c1
                        or MD4.round1Operation(b0, c1, d1, a1, x[3], 19) != b1
                        or MD4.round1Operation(a1, b1, c1, d1, x[4], 3) != a2
                        or MD4.round1Operation(d1, a2, b1, c1, x[5], 7) != d2
                        or MD4.round2Operation(a4, b4, c4, d4, x[0], 3) != a5
                    ):
                        return None
                    corrected_d5 = MD4.round2Operation(d4, a5, b4, c4, x[4], 5)
                    if (corrected_d5 ^ old_d5) & (1 << 18) == 0:
                        return None
                    if (corrected_d5 ^ a5) & (1 << 18) != 0:
                        return None
                else:
                    x[4] = (
                        x[4] + (1 << (i - 5))
                        if ((a2 & (1 << (i - 2))) == 0)
                        else x[4] - (1 << (i - 5))
                    ) % 0x100000000
                    a2 = MD4.round1Operation(a1, b1, c1, d1, x[4], 3)
                    x[5] = MD4.unround1Operation(d1, a2, b1, c1, d2, 7)
                    x[6] = MD4.unround1Operation(c1, d2, a2, b1, c2, 11)
                    x[7] = MD4.unround1Operation(b1, c2, d2, a2, b2, 19)
                    x[8] = MD4.unround1Operation(a2, b2, c2, d2, a3, 3)
                d5 = MD4.round2Operation(d4, a5, b4, c4, x[4], 5)
                # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
                #  raise ValueError
            # if (not MD4.verifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 2)):
            #  raise ValueError

            # c5,26 = d5,26, c5,27 = d5,27, c5,29 = d5,29, c5,30 = d5,30, c5,32 = d5,32
            if stage_observer is not None:
                stage_observer("before_c5", b"".join(word.to_bytes(4, "little") for word in x))
            c5 = MD4.round2Operation(c4, d5, a5, b4, x[8], 9)
            c5mods = [25, 26, 28, 29, 30, 31] if bNaito else [25, 26, 28, 29, 31]
            # bContinue = False
            for i in c5mods:
                if (
                    i == 25
                    and (c5 & (1 << 25)) == (d5 & (1 << 25))
                    or i == 26
                    and (c5 & (1 << 26)) == (d5 & (1 << 26))
                    or i == 28
                    and (c5 & (1 << 28)) == (d5 & (1 << 28))
                    or i == 29
                    and (c5 & (1 << 29)) == (d5 & (1 << 29))
                    or i == 30
                    and (c5 & (1 << 30)) != 0
                    or i == 31
                    and (c5 & (1 << 31)) == (d5 & (1 << 31))
                ):
                    if stage_observer is not None and i != 31:
                        stage_observer(f"c5_{i}", b"".join(word.to_bytes(4, "little") for word in x))
                    continue
                if i == 29 or i == 30:
                    old_a3 = a3
                    x[8] = (
                        x[8] + (1 << (i - 9))
                        if ((a3 & (1 << (i - 6))) == 0)
                        else x[8] - (1 << (i - 9))
                    ) % 0x100000000
                    a3 = MD4.round1Operation(a2, b2, c2, d2, x[8], 3)
                    x[9] = MD4.unround1Operation(d2, a3, b2, c2, d3, 7)
                    x[10] = MD4.unround1Operation(c2, d3, a3, b2, c3, 11)
                    x[11] = MD4.unround1Operation(b2, c3, d3, a3, b3, 19)
                    x[12] = MD4.unround1Operation(a3, b3, c3, d3, a4, 3)
                    if (
                        a3 ^ old_a3 != 1 << (i - 6)
                        or MD4.round1Operation(d2, a3, b2, c2, x[9], 7) != d3
                        or MD4.round1Operation(c2, d3, a3, b2, x[10], 11) != c3
                        or MD4.round1Operation(b2, c3, d3, a3, x[11], 19) != b3
                        or MD4.round1Operation(a3, b3, c3, d3, x[12], 3) != a4
                        or MD4.round2Operation(a4, b4, c4, d4, x[0], 3) != a5
                        or MD4.round2Operation(d4, a5, b4, c4, x[4], 5) != d5
                    ):
                        return None
                    corrected_c5 = MD4.round2Operation(c4, d5, a5, b4, x[8], 9)
                    if i == 29 and (corrected_c5 & (1 << 29)) != (d5 & (1 << 29)):
                        return None
                    if i == 30 and not corrected_c5 & (1 << 30):
                        return None
                elif (i == 28 or i == 31) and bNaito:
                    # The m14 edit changes exactly one c4 selector bit only
                    # under these four shields. Bit 31 additionally needs
                    # Table 3's carry from c5 bit 30.
                    bit = 1 << (19 if i == 28 else 21)
                    if not (
                        (c4 & bit) == 0
                        and (d4 & bit) == (a4 & bit)
                        and (b4 & bit) == (d4 & bit)
                        and (a5 & bit) == (b4 & bit)
                        and (i != 31 or (c5 & (1 << 30)) != 0)
                    ):
                        return None
                    if i == 28:
                        x[14] = (x[14] + (1 << (i - 20))) & 0xFFFFFFFF
                    else:
                        x[14] = (x[14] + (1 << (i - 21))) & 0xFFFFFFFF
                    c4 = MD4.round1Operation(c3, d4, a4, b3, x[14], 11)
                    if (
                        MD4.round1Operation(b3, c4, d4, a4, x[15], 19) != b4
                        or MD4.round2Operation(a4, b4, c4, d4, x[0], 3) != a5
                        or MD4.round2Operation(d4, a5, b4, c4, x[4], 5) != d5
                    ):
                        return None
                    c5 = MD4.round2Operation(c4, d5, a5, b4, x[8], 9)
                    if (c5 & (1 << i)) != (d5 & (1 << i)):
                        return None
                else:
                    if i not in (25, 26):
                        return None
                    bit = 1 << (i - 9)
                    if (d2 & bit) != 0 or (c2 & bit) != 0 or (b2 & bit) != 0:
                        return None
                    old_d2 = d2
                    x[5] = (x[5] + (1 << (i - 16))) & 0xFFFFFFFF
                    d2 = MD4.round1Operation(d1, a2, b1, c1, x[5], 7)
                    x[6] = MD4.unround1Operation(c1, d2, a2, b1, c2, 11)
                    x[8] = (x[8] - bit) & 0xFFFFFFFF
                    x[9] = (x[9] - bit) & 0xFFFFFFFF
                    if (
                        d2 ^ old_d2 != bit
                        or MD4.round1Operation(c1, d2, a2, b1, x[6], 11) != c2
                        or MD4.round1Operation(b1, c2, d2, a2, x[7], 19) != b2
                        or MD4.round1Operation(a2, b2, c2, d2, x[8], 3) != a3
                        or MD4.round1Operation(d2, a3, b2, c2, x[9], 7) != d3
                        or MD4.round2Operation(a4, b4, c4, d4, x[0], 3) != a5
                        or MD4.round2Operation(d4, a5, b4, c4, x[4], 5) != d5
                    ):
                        return None
                    corrected_c5 = MD4.round2Operation(c4, d5, a5, b4, x[8], 9)
                    if (corrected_c5 & (1 << i)) != (d5 & (1 << i)):
                        return None
                c5 = MD4.round2Operation(c4, d5, a5, b4, x[8], 9)
                if stage_observer is not None and i != 31:
                    stage_observer(f"c5_{i}", b"".join(word.to_bytes(4, "little") for word in x))
                # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
                #  raise ValueError
            # if (bContinue): continue
            # c5,26 when not equal to d5,19 and c5,29 are stomping on first round conditions and must have more modifications to correct
            # if (not MD4.verifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 3)):
            #  raise ValueError

            # b5,29 = c5,29, b5,30 = 1, b5,32 = 0
            if stage_observer is not None:
                stage_observer("after_c5", b"".join(word.to_bytes(4, "little") for word in x))
            b5 = MD4.round2Operation(b4, c5, d5, a5, x[12], 13)
            b5mods = [28, 29, 31]
            for i in b5mods:
                if (
                    i == 28
                    and (b5 & (1 << 28)) == (c5 & (1 << 28))
                    or i == 29
                    and (b5 & (1 << 29)) != 0
                    or i == 31
                    and (b5 & (1 << 31)) == 0
                ):
                    if stage_observer is not None and i != 31:
                        stage_observer(f"b5_{i}", b"".join(word.to_bytes(4, "little") for word in x))
                    continue
                if i == 29:
                    old_b5 = b5
                    old_b3 = b3
                    mask = 1 << 16
                    if (
                        b3 & mask
                        or a4 & mask
                        or not d4 & mask
                        or not c3 & mask
                        or d3 & mask
                    ):
                        return None
                    x[11] = (x[11] + (1 << 29)) & 0xFFFFFFFF
                    # x[11] = (b3 & (1 << 16)) == 0 ? x[11] + (1 << 29) : x[11] - (1 << 29)
                    # x[12] = (b3 & (1 << 16)) == 0 ? x[12] - (1 << 16) : x[12] + (1 << 16)
                    # x[15] = (b3 & (1 << 16)) == 0 ? x[15] - (1 << 16) : x[15] + (1 << 16)
                    b3 = MD4.round1Operation(b2, c3, d3, a3, x[11], 19)
                    x[12] = (x[12] - (1 << 16)) % 0x100000000
                    x[15] = (x[15] - (1 << 16)) % 0x100000000
                    if (
                        b3 != (old_b3 + mask) & 0xFFFFFFFF
                        or MD4.round1Operation(a3, b3, c3, d3, x[12], 3) != a4
                        or MD4.round1Operation(d3, a4, b3, c3, x[13], 7) != d4
                        or MD4.round1Operation(c3, d4, a4, b3, x[14], 11) != c4
                        or MD4.round1Operation(b3, c4, d4, a4, x[15], 19) != b4
                        or MD4.round2Operation(a4, b4, c4, d4, x[0], 3) != a5
                        or MD4.round2Operation(d4, a5, b4, c4, x[4], 5) != d5
                        or MD4.round2Operation(c4, d5, a5, b4, x[8], 9) != c5
                        or (
                            (old_b5 ^ MD4.round2Operation(b4, c5, d5, a5, x[12], 13))
                            & (1 << 29)
                        )
                        == 0
                    ):
                        return None
                else:
                    old_b5 = b5
                    mask = 1 << (i - 13)
                    if c3 & mask or (d3 ^ a3) & mask or not b3 & mask or not a4 & mask:
                        return None
                    x[10] = (x[10] + (1 << (i - 24))) & 0xFFFFFFFF
                    # x[10] = (c3 & (1 << (i - 13))) == 0 ? x[10] + (1 << (i - 24)) : x[10] - (1 << (i - 24))
                    # x[12] = (c3 & (1 << (i - 13))) == 0 ? x[12] - (1 << (i - 13)) : x[12] + (1 << (i - 13))
                    # x[14] = (c3 & (1 << (i - 13))) == 0 ? x[14] - (1 << (i - 13)) : x[14] + (1 << (i - 13))
                    c3 = MD4.round1Operation(c2, d3, a3, b2, x[10], 11)
                    x[12] = (x[12] - (1 << (i - 13))) % 0x100000000
                    x[14] = (x[14] - (1 << (i - 13))) % 0x100000000
                    if (
                        MD4.round1Operation(b2, c3, d3, a3, x[11], 19) != b3
                        or MD4.round1Operation(a3, b3, c3, d3, x[12], 3) != a4
                        or MD4.round1Operation(d3, a4, b3, c3, x[13], 7) != d4
                        or MD4.round1Operation(c3, d4, a4, b3, x[14], 11) != c4
                        or MD4.round1Operation(b3, c4, d4, a4, x[15], 19) != b4
                        or MD4.round2Operation(a4, b4, c4, d4, x[0], 3) != a5
                        or MD4.round2Operation(d4, a5, b4, c4, x[4], 5) != d5
                        or MD4.round2Operation(c4, d5, a5, b4, x[8], 9) != c5
                        or (
                            (old_b5 ^ MD4.round2Operation(b4, c5, d5, a5, x[12], 13))
                            & (1 << i)
                        )
                        == 0
                    ):
                        return None
                b5 = MD4.round2Operation(b4, c5, d5, a5, x[12], 13)
                if stage_observer is not None and i != 31:
                    stage_observer(f"b5_{i}", b"".join(word.to_bytes(4, "little") for word in x))
                # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
                #  raise ValueError
            # if (not MD4.verifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 4)):
            #  raise ValueError

            # a6,29 = 1, a6,32 = 1
            # newly discovered condition: a6,30 = 0
            if stage_observer is not None:
                stage_observer("after_b5", b"".join(word.to_bytes(4, "little") for word in x))
            a6 = MD4.round2Operation(a5, b5, c5, d5, x[1], 3)
            a6mods = [28, 29, 31] if bNaito else [28, 31]
            for i in a6mods:
                if (
                    i == 28
                    and (a6 & (1 << 28)) != 0
                    or i == 29
                    and (a6 & (1 << 29)) == 0
                    or i == 31
                    and (a6 & (1 << 31)) != 0
                ):
                    continue
                # if (not ((b1 & (1 << ((i + 4) % 32))) != 0)):
                #  raise ValueError
                x[1] = (
                    x[1] + (1 << (i - 3))
                    if ((d1 & (1 << ((i + 4) % 32))) == 0)
                    else x[1] - (1 << (i - 3))
                ) % 0x100000000
                d1 = MD4.round1Operation(d0, a1, b0, c0, x[1], 7)
                x[2] = MD4.unround1Operation(c0, d1, a1, b0, c1, 11)
                x[3] = MD4.unround1Operation(b0, c1, d1, a1, b1, 19)
                x[5] = MD4.unround1Operation(d1, a2, b1, c1, d2, 7)
                a6 = MD4.round2Operation(a5, b5, c5, d5, x[1], 3)
                # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
                #  raise ValueError
            # if (not MD4.verifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 5)):
            #  raise ValueError

            # d6,29 = b5,29
            if stage_observer is not None:
                stage_observer("after_a6", b"".join(word.to_bytes(4, "little") for word in x))
            d6 = MD4.round2Operation(d5, a6, b5, c5, x[5], 5)
            if (d6 & (1 << 28)) != (b5 & (1 << 28)):
                # if (not ((b2 & (1 << 30)) != 0)):
                #  raise ValueError
                x[5] = (
                    x[5] + (1 << 23) if ((d2 & (1 << 30)) == 0) else x[5] - (1 << 23)
                ) % 0x100000000
                d2 = MD4.round1Operation(d1, a2, b1, c1, x[5], 7)
                d6 = MD4.round2Operation(d5, a6, b5, c5, x[5], 5)
                x[6] = MD4.unround1Operation(c1, d2, a2, b1, c2, 11)
                x[7] = MD4.unround1Operation(b1, c2, d2, a2, b2, 19)
                x[9] = MD4.unround1Operation(d2, a3, b2, c2, d3, 7)
            # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
            #  raise ValueError
            # if (not MD4.verifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 6)):
            #  raise ValueError

            # c6,29 = d6,29, c6,30 = d6,30 + 1, c6,32 = d6,32 + 1
            if stage_observer is not None:
                stage_observer("after_d6", b"".join(word.to_bytes(4, "little") for word in x))
            c6 = MD4.round2Operation(c5, d6, a6, b5, x[9], 9)
            c6mods = [28, 29]
            for i in c6mods:
                if (
                    i == 28
                    and (c6 & (1 << 28)) == (d6 & (1 << 28))
                    or i == 29
                    and (c6 & (1 << 29)) != (d6 & (1 << 29))
                ):
                    continue
                # if (not ((b3 & (1 << (i - 2))) != 0)):
                #  raise ValueError
                x[9] = (
                    x[9] + (1 << (i - 9))
                    if ((d3 & (1 << (i - 2))) == 0)
                    else x[9] - (1 << (i - 9))
                ) % 0x100000000
                d3 = MD4.round1Operation(d2, a3, b2, c2, x[9], 7)
                x[10] = MD4.unround1Operation(c2, d3, a3, b2, c3, 11)
                x[11] = MD4.unround1Operation(b2, c3, d3, a3, b3, 19)
                x[13] = MD4.unround1Operation(d3, a4, b3, c3, d4, 7)
                c6 = MD4.round2Operation(c5, d6, a6, b5, x[9], 9)
                # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
                #  raise ValueError
            if (c6 & (1 << 31)) == (d6 & (1 << 31)):
                # if (not ((c2 & (1 << 22)) == 0 and (not bNaito or (d2 & (1 << 22)) == (a2 & (1 << 22))) and (b2 & (1 << 22)) == 0)):
                #  raise ValueError
                if not bNaito and not ((d2 & (1 << 22)) == (a2 & (1 << 22))):
                    # if c5,32 and c6,32 are both corrected, an error will occur need to detect and return...
                    return None
                    # continue
                x[6] = (
                    x[6] + (1 << 11) if (c2 & (1 << 22)) == 0 else x[6] - (1 << 11)
                ) % 0x100000000
                c2 = MD4.round1Operation(c1, d2, a2, b1, x[6], 11)
                x[9] = (x[9] - (1 << 22)) % 0x100000000
                c6 = MD4.round2Operation(c5, d6, a6, b5, x[9], 9)
                x[10] = (x[10] - (1 << 22)) % 0x100000000
            # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito)):
            #  raise ValueError

            if stage_observer is not None:
                stage_observer("after_c6", b"".join(word.to_bytes(4, "little") for word in x))
            b6 = MD4.round2Operation(b5, c6, d6, a6, x[13], 13)
            a7 = MD4.round2Operation(a6, b6, c6, d6, x[2], 3)
            d7 = MD4.round2Operation(d6, a7, b6, c6, x[6], 5)
            c7 = MD4.round2Operation(c6, d7, a7, b6, x[10], 9)
            b7 = MD4.round2Operation(b6, c7, d7, a7, x[14], 13)
            a8 = MD4.round2Operation(a7, b7, c7, d7, x[3], 3)
            d8 = MD4.round2Operation(d7, a8, b7, c7, x[7], 5)
            c8 = MD4.round2Operation(c7, d8, a8, b7, x[11], 9)
            b8 = MD4.round2Operation(b7, c8, d8, a8, x[15], 13)
            a9 = MD4.round3Operation(a8, b8, c8, d8, x[0], 3)
            d9 = MD4.round3Operation(d8, a9, b8, c8, x[8], 9)
            c9 = MD4.round3Operation(c8, d9, a9, b8, x[4], 11)
            b9 = MD4.round3Operation(b8, c9, d9, a9, x[12], 15)
            a10 = MD4.round3Operation(a9, b9, c9, d9, x[2], 3)
            # if (not MD4.verifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 7)):
            #  raise ValueError

            if (
                bNaito
                or (b4 & (1 << 31)) == (c4 & (1 << 31))
                and ((a6 & (1 << 29)) == 0)
            ) and ((b9 & (1 << 31)) != 0 and (a10 & (1 << 31)) != 0):
                return bytes(
                    [
                        item
                        for sublist in [y.to_bytes(4, "little") for y in x]
                        for item in sublist
                    ]
                )
            if bNaito:
                break
        if bNaito:
            # ...round 3 modifications for exact collision not known how to hold without stomping on rounds 1 and 2
            # for all values except b3,20, b3,21, b3,22, b3,23, b3,26, b3,27, b3,28, b3,29, b3,30, b3,32 + b3,16, b3,17, b3,19
            # cannot stomp on these first round bit positions either: 10, 12, 29 + 7, 9, 10, 28, 31 + 0, 3, 7, 9, 12, 29
            permutebits = [
                4,
                5,
                11,
                13,
                14,
                15,
                16,
                17,
                18,
                19,
                20,
                21,
                22,
                23,
                24,
                25,
                26,
                27,
                30,
            ]  # b3 free bit indexes: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 17, 23, 24, 30]
            b3save, x11save, x15save = b3, x[11], x[15]
            if stage_observer is not None:
                stage_observer("fallback", b"".join(word.to_bytes(4, "little") for word in x))
            # if (not ((c3 & ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30))) ==
            #     (d3 & ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30))) and
            #     (a4 & ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30))) == 0 and
            #     (d4 & ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30))) != 0)):
            #  raise ValueError
            for i in range(1, 1 << 19):
                for c in range(19):
                    if (i & (1 << c)) != 0:
                        # if (not ((c3 & (1 << ((19 + permutebits[c]) % 32))) == (d3 & (1 << ((19 + permutebits[c]) % 32))) and (a4 & (1 << ((19 + permutebits[c]) % 32))) == 0 and (d4 & (1 << ((19 + permutebits[c]) % 32))) != 0)):
                        #  raise ValueError
                        x[11] = (
                            x[11] + (1 << (permutebits[c]))
                            if (b3 & (1 << ((19 + permutebits[c]) % 32))) == 0
                            else x[11] - (1 << (permutebits[c]))
                        ) % 0x100000000
                        b3 = MD4.round1Operation(b2, c3, d3, a3, x[11], 19)
                        # c4 = ROL(c3 + ((d4 & a4) | (~d4 & b3)) + x[14], 11) //d4 should be set not unset like the paper shows or this will fail
                        # c4 = Round1Operation(c3, d4, a4, b3, x[14], 11)
                        x[15] = MD4.unround1Operation(b3, c4, d4, a4, b4, 19)
                c8 = MD4.round2Operation(c7, d8, a8, b7, x[11], 9)
                b8 = MD4.round2Operation(b7, c8, d8, a8, x[15], 13)
                # if (not MD4.verifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito) or
                #    not MD4.verifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 7)):
                #  raise ValueError
                a9 = MD4.round3Operation(a8, b8, c8, d8, x[0], 3)
                d9 = MD4.round3Operation(d8, a9, b8, c8, x[8], 9)
                c9 = MD4.round3Operation(c8, d9, a9, b8, x[4], 11)
                # b9,32 = 1
                b9 = MD4.round3Operation(b8, c9, d9, a9, x[12], 15)
                # a10,32 = 1
                a10 = MD4.round3Operation(a9, b9, c9, d9, x[2], 3)
                if (b9 & (1 << 31)) != 0 and (a10 & (1 << 31)) != 0:
                    return bytes(
                        [
                            item
                            for sublist in [y.to_bytes(4, "little") for y in x]
                            for item in sublist
                        ]
                    )
                b3 = b3save
                x[11] = x11save
                x[15] = x15save
        return None


@dataclass(frozen=True)
class Md4Collision:
    left: bytes
    right: bytes
    digest: bytes
    attempts: int


def apply_wang_differential(message: bytes) -> bytes:
    """Apply Delta m1=2^31, Delta m2=2^31-2^28, Delta m12=-2^16."""
    if len(message) != 64:
        raise ValueError("Wang's differential requires one 64-byte MD4 block")
    return MD4.applyWangDifferential(message)


def apply_wang_differential_manual(message: bytes) -> bytes:
    """Apply the three 32-bit word deltas with explicit little-endian bytes."""
    if len(message) != 64:
        raise ValueError("Wang's differential requires one 64-byte MD4 block")
    output = bytearray(message)
    for index, delta in ((1, 1 << 31), (2, (1 << 31) - (1 << 28)), (12, -(1 << 16))):
        value = 0
        for offset in range(4):
            value |= output[4 * index + offset] << (8 * offset)
        value = (value + delta) & 0xFFFFFFFF
        for offset in range(4):
            output[4 * index + offset] = (value >> (8 * offset)) & 255
    return bytes(output)


def generate_collision(
    entropy: Entropy | None = None,
    *,
    max_attempts: int = retry_budget(3, 4),
    manual_digest: bool = False,
) -> Md4Collision:
    """Try fresh blocks, then finish with a certified all-zero source block.

    The fallback runs the same Wang/Naito modifier; it does not embed a
    collision pair. Lean certifies that source selects a collision at mask 1.
    ``max_attempts=0`` selects the deterministic route immediately.
    """
    if max_attempts < 0:
        raise ValueError("Collision search needs a nonnegative random-attempt budget")
    source = entropy or SecureEntropy()
    digest = md4_digest_manual if manual_digest else REVIEWED_MD4.digest

    def verified(candidate: bytes | None, attempt: int) -> Md4Collision | None:
        if candidate is None or not has_implemented_path(candidate):
            return None
        partner = (
            apply_wang_differential_manual(candidate)
            if manual_digest
            else apply_wang_differential(candidate)
        )
        left_digest = digest(candidate)
        if candidate != partner and left_digest == digest(partner):
            return Md4Collision(candidate, partner, left_digest, attempt)
        return None

    for attempt in range(1, max_attempts + 1):
        result = verified(MD4.wangsAttack(source.bytes(64), True, True), attempt)
        if result is not None:
            return result

    result = verified(MD4.wangsAttack(bytes(64), True, True), max_attempts + 1)
    if result is None:
        raise RuntimeError("Certified zero-block MD4 completion failed")
    return result
