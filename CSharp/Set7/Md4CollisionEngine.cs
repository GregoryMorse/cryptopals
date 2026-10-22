using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Cryptopals.Set7;

internal sealed class Md4CollisionEngine : HashAlgorithm
{
    internal const uint NaitoShieldMask = ((1u << 15) - 1u) |
        (1u << 17) | (1u << 23) | (1u << 24) | (1u << 30);

    internal static uint[] DecodeBlockWordsManual(ReadOnlySpan<byte> block)
    {
        if (block.Length != 64)
            throw new ArgumentException("MD4 word decoding requires one 64-byte block.");
        uint[] words = new uint[16];
        for (int index = 0; index < 16; index++)
        {
            int start = 4 * index;
            words[index] = (uint)block[start]
                | ((uint)block[start + 1] << 8)
                | ((uint)block[start + 2] << 16)
                | ((uint)block[start + 3] << 24);
        }
        return words;
    }

    internal static uint[] DecodeBlockWords(ReadOnlySpan<byte> block)
    {
        if (block.Length != 64)
            throw new ArgumentException("MD4 word decoding requires one 64-byte block.");
        uint[] words = new uint[16];
        for (int index = 0; index < 16; index++)
            words[index] = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(4 * index, 4));
        return words;
    }

    internal static byte[] SnapshotWordsManual(ReadOnlySpan<uint> words)
    {
        if (words.Length != 16)
            throw new ArgumentException("MD4 word encoding requires sixteen words.");
        byte[] snapshot = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                snapshot[4 * index + offset] = (byte)(words[index] >> (8 * offset));
        return snapshot;
    }

    internal static byte[] SnapshotWords(uint[] words)
    {
        byte[] snapshot = new byte[4 * words.Length];
        for (int index = 0; index < words.Length; index++)
            BinaryPrimitives.WriteUInt32LittleEndian(
                snapshot.AsSpan(4 * index, 4), words[index]);
        return snapshot;
    }

    private static byte[] EncodeLength(ulong bits)
    {
        byte[] encoded = new byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64LittleEndian(encoded, bits);
        return encoded;
    }

    internal static uint A3Target(uint raw, uint b2)
    {
        uint target = raw | ((1u << 12) | (1u << 13) | (1u << 14) | (1u << 21));
        target &= ~((1u << 16) | (1u << 18) | (1u << 19) | (1u << 20));
        target ^= (target & (1u << 22)) ^ (b2 & (1u << 22));
        target ^= (target & (1u << 25)) ^ (b2 & (1u << 25));
        return target;
    }

    internal static uint D3Target(uint raw, uint a3, bool multi)
    {
        uint target = raw & ~((1u << 16) | (1u << 19) | (1u << 22));
        target |= (1u << 12) | (1u << 13) | (1u << 14) | (1u << 20) | (1u << 21) | (1u << 25);
        target ^= (target & (1u << 29)) ^ (a3 & (1u << 29));
        if (multi)
        {
            target ^= (target & (1u << 15)) ^ (a3 & (1u << 15));
            target ^= (target & (1u << 18)) ^ (a3 & (1u << 18));
        }
        return target;
    }

    internal static uint C3Target(uint raw, uint d3, bool multi, bool naito)
    {
        uint target = raw & ~((1u << 19) | (1u << 20) | (1u << 21) |
            (1u << 22) | (1u << 25));
        target |= (1u << 16) | (1u << 29);
        target ^= (target ^ d3) & (1u << 31);
        if (multi)
        {
            target &= ~((1u << 15) | (1u << 18));
            if (naito) target ^= (target ^ d3) & NaitoShieldMask;
        }
        return target;
    }

    internal static uint B3Target(uint raw, uint c3, bool multi)
    {
        uint target = (raw | ((1u << 20) | (1u << 21) | (1u << 25))) &
            ~((1u << 19) | (1u << 29) | (1u << 31));
        target ^= (target ^ c3) & (1u << 22);
        if (multi)
        {
            target |= (1u << 15) | (1u << 18) | (1u << 26) | (1u << 27);
            target &= ~(1u << 16);
        }
        return target;
    }

    internal static uint A4Target(uint raw, uint b3, bool multi, bool naito)
    {
        uint target = (raw | (1u << 29)) &
            ~((1u << 22) | (1u << 25) | (1u << 31));
        target ^= (target ^ b3) & ((1u << 26) | (1u << 28));
        if (multi)
        {
            target = (target | ((1u << 15) | (1u << 18))) & ~(1u << 16);
            if (naito) target &= ~NaitoShieldMask;
        }
        return target;
    }

    private uint _a;
    private uint _b;
    private uint _c;
    private uint _d;
    private uint[] _x;
    private ulong _bytesProcessed;
    private bool _dontInit = false;
    public bool _dontPad = false;
    public bool _bigEndian = false;
    public Md4CollisionEngine()
    {
        _x = new uint[16];
        Initialize();
    }
    public void InitFromHashLen(byte[] h, int blocks)
    {
        _a = BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(0, 4));
        _b = BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(4, 4));
        _c = BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(8, 4));
        _d = BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(12, 4));
        _bytesProcessed = (ulong)blocks * 64;
        _dontInit = true;
    }
    static public byte[] MD4Pad(byte[] message_array, int PriorBlocks = 0)
    {
        if (PriorBlocks < 0) throw new ArgumentOutOfRangeException(nameof(PriorBlocks));
        int r = message_array.Length % 64;
        int zeros = (55 - r + 64) % 64;
        ulong bits = checked(((ulong)message_array.Length + (ulong)PriorBlocks * 64UL) * 8UL);
        return message_array.Concat(new byte[] { 0x80 })
            .Concat(Enumerable.Repeat((byte)0, zeros))
            .Concat(EncodeLength(bits)).ToArray();
    }
    public override void Initialize()
    {
        if (!_dontInit)
        {
            _a = 0x67452301;
            _b = 0xefcdab89;
            _c = 0x98badcfe;
            _d = 0x10325476;

            _bytesProcessed = 0;
        }
        else _dontInit = false;
    }

    protected override void HashCore(byte[] array, int offset, int length)
    {
        ProcessMessage(array.Skip(offset).Take(length).ToArray());
    }

    protected override byte[] HashFinal()
    {
        try
        {
            if (!_dontPad) ProcessMessage(Padding());

            byte[] digest = SnapshotWords([_a, _b, _c, _d]);
            if (_bigEndian)
                for (int offset = 0; offset < digest.Length; offset += sizeof(uint))
                    Array.Reverse(digest, offset, sizeof(uint));
            return digest;
        }
        finally
        {
            Initialize();
        }
    }

    private void ProcessMessage(IEnumerable<byte> bytes)
    {
        foreach (byte b in bytes)
        {
            int c = (int)(_bytesProcessed & 63);
            int i = c >> 2;
            int s = (c & 3) << 3;

            _x[i] = (_x[i] & ~((uint)255 << s)) | ((uint)b << s);

            if (c == 63)
            {
                Process16WordBlock();
            }

            _bytesProcessed++;
        }
    }
    private IEnumerable<byte> Padding()
    {
        int zeros = (55 - (int)(_bytesProcessed % 64) + 64) % 64;
        return new byte[] { 0x80 }
           .Concat(Enumerable.Repeat((byte)0, zeros))
           .Concat(EncodeLength(_bytesProcessed << 3));
    }

    private void Process16WordBlock()
    {
        uint aa = _a;
        uint bb = _b;
        uint cc = _c;
        uint dd = _d;
        foreach (int k in new[] { 0, 4, 8, 12 })
        {
            aa = Round1Operation(aa, bb, cc, dd, _x[k], 3);
            dd = Round1Operation(dd, aa, bb, cc, _x[k + 1], 7);
            cc = Round1Operation(cc, dd, aa, bb, _x[k + 2], 11);
            bb = Round1Operation(bb, cc, dd, aa, _x[k + 3], 19);
        }

        foreach (int k in new[] { 0, 1, 2, 3 })
        {
            aa = Round2Operation(aa, bb, cc, dd, _x[k], 3);
            dd = Round2Operation(dd, aa, bb, cc, _x[k + 4], 5);
            cc = Round2Operation(cc, dd, aa, bb, _x[k + 8], 9);
            bb = Round2Operation(bb, cc, dd, aa, _x[k + 12], 13);
        }

        foreach (int k in new[] { 0, 2, 1, 3 })
        {
            aa = Round3Operation(aa, bb, cc, dd, _x[k], 3);
            dd = Round3Operation(dd, aa, bb, cc, _x[k + 8], 9);
            cc = Round3Operation(cc, dd, aa, bb, _x[k + 4], 11);
            bb = Round3Operation(bb, cc, dd, aa, _x[k + 12], 15);
        }

        unchecked
        {
            _a += aa;
            _b += bb;
            _c += cc;
            _d += dd;
        }
    }

    private static uint ROL(uint value, int numberOfBits)
    {
        return (value << numberOfBits) | (value >> (32 - numberOfBits));
    }

    private static uint Round1Operation(uint a, uint b, uint c, uint d, uint xk, int s)
    {
        unchecked
        {
            return ROL(a + ((b & c) | (~b & d)) + xk, s);
        }
    }

    private static uint Round2Operation(uint a, uint b, uint c, uint d, uint xk, int s)
    {
        unchecked
        {
            return ROL(a + ((b & c) | (b & d) | (c & d)) + xk + 0x5a827999, s);
        }
    }
    private static uint Round3Operation(uint a, uint b, uint c, uint d, uint xk, int s)
    {
        unchecked
        {
            return ROL(a + (b ^ c ^ d) + xk + 0x6ed9eba1, s);
        }
    }
    private static uint ROR(uint value, int numberOfBits)
    {
        return (value >> numberOfBits) | (value << (32 - numberOfBits));
    }
    private static uint Unround1Operation(uint a, uint b, uint c, uint d, uint xk, int s)
    {
        unchecked
        {
            return ROR(xk, s) - a - ((b & c) | (~b & d));
        }
    }
    private static uint Unround2Operation(uint a, uint b, uint c, uint d, uint xk, int s)
    {
        unchecked
        {
            return ROR(xk, s) - a - ((b & c) | (b & d) | (c & d)) - 0x5a827999;
        }
    }
    private static uint Unround3Operation(uint a, uint b, uint c, uint d, uint xk, int s)
    {
        unchecked
        {
            return ROR(xk, s) - a - (b ^ c ^ d) - 0x6ed9eba1;
        }
    }
    public static byte[] ApplyWangDifferential(byte[] bytes)
    {
        uint[] x = DecodeBlockWords(bytes);
        unchecked
        {
            x[1] += ((uint)1 << 31);
            x[2] += ((uint)1 << 31) - (1 << 28);
            x[12] -= ((uint)1 << 16);
        }
        return SnapshotWords(x);
    }
    public static bool HasWangsConditions(uint[] x, bool bNaito, int stage = 0)
    { //stage 0 is first round, stages 1-7 around second round per modification variable, stage 8 is third round
        uint a0 = 0x67452301;
        uint b0 = 0xefcdab89;
        uint c0 = 0x98badcfe;
        uint d0 = 0x10325476;
        uint a1 = Round1Operation(a0, b0, c0, d0, x[0], 3);
        uint d1 = Round1Operation(d0, a1, b0, c0, x[1], 7);
        uint c1 = Round1Operation(c0, d1, a1, b0, x[2], 11);
        uint b1 = Round1Operation(b0, c1, d1, a1, x[3], 19);
        uint a2 = Round1Operation(a1, b1, c1, d1, x[4], 3);
        uint d2 = Round1Operation(d1, a2, b1, c1, x[5], 7);
        uint c2 = Round1Operation(c1, d2, a2, b1, x[6], 11);
        uint b2 = Round1Operation(b1, c2, d2, a2, x[7], 19);
        uint a3 = Round1Operation(a2, b2, c2, d2, x[8], 3);
        uint d3 = Round1Operation(d2, a3, b2, c2, x[9], 7);
        uint c3 = Round1Operation(c2, d3, a3, b2, x[10], 11);
        uint b3 = Round1Operation(b2, c3, d3, a3, x[11], 19);
        uint a4 = Round1Operation(a3, b3, c3, d3, x[12], 3);
        uint d4 = Round1Operation(d3, a4, b3, c3, x[13], 7);
        uint c4 = Round1Operation(c3, d4, a4, b3, x[14], 11);
        uint b4 = Round1Operation(b3, c4, d4, a4, x[15], 19);
        if (!(((a1 & (1 << 6)) == (b0 & (1 << 6))) &&
            (d1 & (1 << 6)) == 0 && (d1 & (1 << 7)) == (a1 & (1 << 7)) && (d1 & (1 << 10)) == (a1 & (1 << 10)) &&
            (c1 & (1 << 6)) != 0 && (c1 & (1 << 7)) != 0 && (c1 & (1 << 10)) == 0 && (c1 & (1 << 25)) == (d1 & (1 << 25)) &&
            (b1 & (1 << 6)) != 0 && (b1 & (1 << 7)) == 0 && (b1 & (1 << 10)) == 0 && (b1 & (1 << 25)) == 0 &&
            (a2 & (1 << 7)) != 0 && (a2 & (1 << 10)) != 0 && (a2 & (1 << 25)) == 0 && (a2 & (1 << 13)) == (b1 & (1 << 13)) &&
            (d2 & (1 << 13)) == 0 && (d2 & (1 << 25)) != 0 && (d2 & (1 << 18)) == (a2 & (1 << 18)) && (d2 & (1 << 19)) == (a2 & (1 << 19)) && (d2 & (1 << 20)) == (a2 & (1 << 20)) && (d2 & (1 << 21)) == (a2 & (1 << 21)) &&
            (c2 & (1 << 13)) == 0 && (c2 & (1 << 18)) == 0 && (c2 & (1 << 19)) == 0 && (c2 & (1 << 21)) == 0 && (c2 & (1 << 20)) != 0 && (c2 & (1 << 12)) == (d2 & (1 << 12)) && (c2 & (1 << 14)) == (d2 & (1 << 14)) &&
            (b2 & (1 << 12)) != 0 && (b2 & (1 << 13)) != 0 && (b2 & (1 << 14)) == 0 && (b2 & (1 << 18)) == 0 && (b2 & (1 << 19)) == 0 && (b2 & (1 << 20)) == 0 && (b2 & (1 << 21)) == 0 && (b2 & (1 << 16)) == (c2 & (1 << 16)) &&
            (a3 & (1 << 12)) != 0 && (a3 & (1 << 13)) != 0 && (a3 & (1 << 14)) != 0 && (a3 & (1 << 21)) != 0 && (a3 & (1 << 16)) == 0 && (a3 & (1 << 18)) == 0 && (a3 & (1 << 19)) == 0 && (a3 & (1 << 20)) == 0 && (a3 & (1 << 22)) == (b2 & (1 << 22)) && (a3 & (1 << 25)) == (b2 & (1 << 25)) &&
            (d3 & (1 << 16)) == 0 && (d3 & (1 << 19)) == 0 && (d3 & (1 << 22)) == 0 && (d3 & (1 << 12)) != 0 && (d3 & (1 << 13)) != 0 && (d3 & (1 << 14)) != 0 && (d3 & (1 << 20)) != 0 && (d3 & (1 << 21)) != 0 && (d3 & (1 << 25)) != 0 && (d3 & (1 << 29)) == (a3 & (1 << 29)) &&
            (c3 & (1 << 19)) == 0 && (c3 & (1 << 20)) == 0 && (c3 & (1 << 21)) == 0 && (c3 & (1 << 22)) == 0 && (c3 & (1 << 25)) == 0 && (c3 & (1 << 16)) != 0 && (c3 & (1 << 29)) != 0 && (c3 & ((uint)1 << 31)) == (d3 & ((uint)1 << 31)) &&
            (b3 & (1 << 20)) != 0 && (b3 & (1 << 21)) != 0 && (b3 & (1 << 25)) != 0 && (b3 & (1 << 19)) == 0 && (b3 & (1 << 29)) == 0 && (b3 & ((uint)1 << 31)) == 0 && (b3 & (1 << 22)) == (c3 & (1 << 22)) &&
            (a4 & (1 << 29)) != 0 && (a4 & (1 << 22)) == 0 && (a4 & (1 << 25)) == 0 && (a4 & ((uint)1 << 31)) == 0 && (a4 & (1 << 26)) == (b3 & (1 << 26)) && (a4 & (1 << 28)) == (b3 & (1 << 28)) &&
            (d4 & (1 << 22)) == 0 && (d4 & (1 << 25)) == 0 && (d4 & (1 << 29)) == 0 && (d4 & (1 << 26)) != 0 && (d4 & (1 << 28)) != 0 && (d4 & ((uint)1 << 31)) != 0 &&
            (c4 & (1 << 26)) == 0 && (c4 & (1 << 28)) == 0 && (c4 & (1 << 29)) == 0 && (c4 & (1 << 22)) != 0 && (c4 & (1 << 25)) != 0 && (c4 & (1 << 18)) == (d4 & (1 << 18)) &&
            (b4 & (1 << 25)) != 0 && (b4 & (1 << 26)) != 0 && (b4 & (1 << 28)) != 0 && (b4 & (1 << 18)) == 0 && (b4 & (1 << 29)) == 0 && (b4 & (1 << 25)) == (c4 & (1 << 25)) && (!bNaito || (b4 & ((uint)1 << 31)) == (c4 & ((uint)1 << 31))))) return false;
        if (stage == 0) return true;
        uint a5 = Round2Operation(a4, b4, c4, d4, x[0], 3);
        uint d5 = Round2Operation(d4, a5, b4, c4, x[4], 5);
        uint c5 = Round2Operation(c4, d5, a5, b4, x[8], 9);
        uint b5 = Round2Operation(b4, c5, d5, a5, x[12], 13);
        uint a6 = Round2Operation(a5, b5, c5, d5, x[1], 3);
        uint d6 = Round2Operation(d5, a6, b5, c5, x[5], 5);
        uint c6 = Round2Operation(c5, d6, a6, b5, x[9], 9);
        uint b6 = Round2Operation(b5, c6, d6, a6, x[13], 13);
        uint a7 = Round2Operation(a6, b6, c6, d6, x[2], 3);
        uint d7 = Round2Operation(d6, a7, b6, c6, x[6], 5);
        uint c7 = Round2Operation(c6, d7, a7, b6, x[10], 9);
        uint b7 = Round2Operation(b6, c7, d7, a7, x[14], 13);
        uint a8 = Round2Operation(a7, b7, c7, d7, x[3], 3);
        uint d8 = Round2Operation(d7, a8, b7, c7, x[7], 5);
        uint c8 = Round2Operation(c7, d8, a8, b7, x[11], 9);
        uint b8 = Round2Operation(b7, c8, d8, a8, x[15], 13);
        if (!((a5 & (1 << 18)) == (c4 & (1 << 18)) && (a5 & (1 << 25)) != 0 && (a5 & (1 << 28)) != 0 && (a5 & ((uint)1 << 31)) != 0 && (a5 & (1 << 26)) == 0 && (!bNaito || ((a5 & (1 << 19)) == (b4 & (1 << 19)) && (a5 & (1 << 21)) == (b4 & (1 << 21)))))) return false;
        if (stage == 1) return true;
        if (!((d5 & (1 << 18)) == (a5 & (1 << 18)) && (d5 & (1 << 25)) == (b4 & (1 << 25)) && (d5 & (1 << 26)) == (b4 & (1 << 26)) && (d5 & (1 << 28)) == (b4 & (1 << 28)) &&
                    (d5 & ((uint)1 << 31)) == (b4 & ((uint)1 << 31)))) return false;
        if (stage == 2) return true;
        if (!((c5 & (1 << 25)) == (d5 & (1 << 25)) && (c5 & (1 << 26)) == (d5 & (1 << 26)) && (c5 & (1 << 28)) == (d5 & (1 << 28)) && (c5 & (1 << 29)) == (d5 & (1 << 29)) && (c5 & ((uint)1 << 31)) == (d5 & ((uint)1 << 31)))) return false;
        if (stage == 3) return true;
        if (!((b5 & (1 << 28)) == (c5 & (1 << 28)) && (b5 & (1 << 29)) != 0 && (b5 & ((uint)1 << 31)) == 0)) return false;
        if (stage == 4) return true;
        if (!((a6 & (1 << 28)) != 0 && (!bNaito || (a6 & (1 << 29)) == 0) && (a6 & ((uint)1 << 31)) != 0)) return false;
        if (stage == 5) return true;
        if (!((d6 & (1 << 28)) == (b5 & (1 << 28)))) return false;
        if (stage == 6) return true;
        if (!((c6 & (1 << 28)) == (d6 & (1 << 28)) && (c6 & (1 << 29)) != (d6 & (1 << 29)) && (c6 & (1 << 31)) != (d6 & (1 << 31)))) return false;
        if (stage == 7) return true;
        uint a9 = Round3Operation(a8, b8, c8, d8, x[0], 3);
        uint d9 = Round3Operation(d8, a9, b8, c8, x[8], 9);
        uint c9 = Round3Operation(c8, d9, a9, b8, x[4], 11);
        uint b9 = Round3Operation(b8, c9, d9, a9, x[12], 15);
        uint a10 = Round3Operation(a9, b9, c9, d9, x[2], 3);
        return ((b9 & ((uint)1 << 31)) != 0 && (a10 & ((uint)1 << 31)) != 0);
    }
    public static bool VerifyConditions2(uint[] x, uint a0, uint b0, uint c0, uint d0, uint a5, uint b5, uint c5, uint d5, uint a6, uint b6, uint c6, uint d6, uint a7, uint b7, uint c7, uint d7, uint a8, uint b8, uint c8, uint d8)
    {
        uint a1 = Round1Operation(a0, b0, c0, d0, x[0], 3);
        uint d1 = Round1Operation(d0, a1, b0, c0, x[1], 7);
        uint c1 = Round1Operation(c0, d1, a1, b0, x[2], 11);
        uint b1 = Round1Operation(b0, c1, d1, a1, x[3], 19);
        uint a2 = Round1Operation(a1, b1, c1, d1, x[4], 3);
        uint d2 = Round1Operation(d1, a2, b1, c1, x[5], 7);
        uint c2 = Round1Operation(c1, d2, a2, b1, x[6], 11);
        uint b2 = Round1Operation(b1, c2, d2, a2, x[7], 19);
        uint a3 = Round1Operation(a2, b2, c2, d2, x[8], 3);
        uint d3 = Round1Operation(d2, a3, b2, c2, x[9], 7);
        uint c3 = Round1Operation(c2, d3, a3, b2, x[10], 11);
        uint b3 = Round1Operation(b2, c3, d3, a3, x[11], 19);
        uint a4 = Round1Operation(a3, b3, c3, d3, x[12], 3);
        uint d4 = Round1Operation(d3, a4, b3, c3, x[13], 7);
        uint c4 = Round1Operation(c3, d4, a4, b3, x[14], 11);
        uint b4 = Round1Operation(b3, c4, d4, a4, x[15], 19);
        return (a5 == Round2Operation(a4, b4, c4, d4, x[0], 3) &&
            d5 == Round2Operation(d4, a5, b4, c4, x[4], 5) &&
            c5 == Round2Operation(c4, d5, a5, b4, x[8], 9) &&
            b5 == Round2Operation(b4, c5, d5, a5, x[12], 13) &&
            a6 == Round2Operation(a5, b5, c5, d5, x[1], 3) &&
            d6 == Round2Operation(d5, a6, b5, c5, x[5], 5) &&
            c6 == Round2Operation(c5, d6, a6, b5, x[9], 9) &&
            b6 == Round2Operation(b5, c6, d6, a6, x[13], 13) &&
            a7 == Round2Operation(a6, b6, c6, d6, x[2], 3) &&
            d7 == Round2Operation(d6, a7, b6, c6, x[6], 5) &&
            c7 == Round2Operation(c6, d7, a7, b6, x[10], 9) &&
            b7 == Round2Operation(b6, c7, d7, a7, x[14], 13) &&
            a8 == Round2Operation(a7, b7, c7, d7, x[3], 3) &&
            d8 == Round2Operation(d7, a8, b7, c7, x[7], 5) &&
            c8 == Round2Operation(c7, d8, a8, b7, x[11], 9) &&
            b8 == Round2Operation(b7, c8, d8, a8, x[15], 13));
    }
    public static bool VerifyConditions(uint[] x, uint a0, uint b0, uint c0, uint d0, uint a1, uint b1, uint c1, uint d1, uint a2, uint b2, uint c2, uint d2, uint a3, uint b3, uint c3, uint d3, uint a4, uint b4, uint c4, uint d4)
    {
        return (a1 == Round1Operation(a0, b0, c0, d0, x[0], 3) &&
            d1 == Round1Operation(d0, a1, b0, c0, x[1], 7) &&
            c1 == Round1Operation(c0, d1, a1, b0, x[2], 11) &&
            b1 == Round1Operation(b0, c1, d1, a1, x[3], 19) &&
            a2 == Round1Operation(a1, b1, c1, d1, x[4], 3) &&
            d2 == Round1Operation(d1, a2, b1, c1, x[5], 7) &&
            c2 == Round1Operation(c1, d2, a2, b1, x[6], 11) &&
            b2 == Round1Operation(b1, c2, d2, a2, x[7], 19) &&
            a3 == Round1Operation(a2, b2, c2, d2, x[8], 3) &&
            d3 == Round1Operation(d2, a3, b2, c2, x[9], 7) &&
            c3 == Round1Operation(c2, d3, a3, b2, x[10], 11) &&
            b3 == Round1Operation(b2, c3, d3, a3, x[11], 19) &&
            a4 == Round1Operation(a3, b3, c3, d3, x[12], 3) &&
            d4 == Round1Operation(d3, a4, b3, c3, x[13], 7) &&
            c4 == Round1Operation(c3, d4, a4, b3, x[14], 11) &&
            b4 == Round1Operation(b3, c4, d4, a4, x[15], 19));
    }
    public static byte[]? WangsAttack(byte[] bytes, bool bMulti, bool bNaito,
        Action<string, byte[]>? stageObserver = null)
    {
        if (bytes.Length != 64) throw new ArgumentException("Message modification requires one 64-byte block.");
        if (!bNaito) throw new ArgumentException("Only the reviewed Naito-corrected modifier is supported.");
        //Naito et al. improvements: Add two sufficient conditions b4,32 = c4,32 and a6,30 = 0 probability 1/4
        //Change the modification method of d5,19 so that both of d5,19 = a5,19 and c5,26 = d5,26 can be corrected probability 7/8
        //wrong correction of c5,29 probability 1/2
        //Change the modification method of c5,32 so that both of c5,32 = d5,32 and c6,32 = d6,32 + 1 can be corrected probability 3/4
        //satisfying condition in 3rd round probability 1/4
        uint[] x = DecodeBlockWordsManual(bytes);

        //step 1 - weak message - single step rules 2^25
        uint a0 = 0x67452301;
        uint b0 = 0xefcdab89;
        uint c0 = 0x98badcfe;
        uint d0 = 0x10325476;
        uint a1, a2, a3, a4, a5, a6, a7, a8, a9, a10;
        uint b1, b2, b3, b4, b5, b6, b7, b8, b9;
        uint c1, c2, c3, c4, c5, c6, c7, c8, c9;
        uint d1, d2, d3, d4, d5, d6, d7, d8, d9;

        //a1,7 = b0,7
        a1 = Round1Operation(a0, b0, c0, d0, x[0], 3);
        a1 ^= (a1 & (1 << 6)) ^ (b0 & (1 << 6));
        //extra condition to allow correcting d5,19 in 2nd round
        if (bMulti && bNaito) a1 ^= (a1 & (1 << 13)) ^ (b0 & (1 << 13));
        x[0] = Unround1Operation(a0, b0, c0, d0, a1, 3);

        //d1,7 = 0, d1,8 = a1,8, d1,11 = a1,11
        d1 = Round1Operation(d0, a1, b0, c0, x[1], 7);
        d1 &= ~(uint)(1 << 6);
        d1 ^= (d1 & (1 << 7)) ^ (a1 & (1 << 7)) ^ (d1 & (1 << 10)) ^ (a1 & (1 << 10));
        //extra condition to allow correcting d5,19 in 2nd round
        if (bMulti && bNaito) d1 &= ~(uint)(1 << 13);
        x[1] = Unround1Operation(d0, a1, b0, c0, d1, 7);

        //c1,7 = 1, c1,8 = 1, c1,11 = 0, c1,26 = d1,26
        c1 = Round1Operation(c0, d1, a1, b0, x[2], 11);
        c1 |= (1 << 6) | (1 << 7);
        c1 &= ~(uint)(1 << 10);
        c1 ^= (c1 & (1 << 25)) ^ (d1 & (1 << 25));
        //extra condition to allow correcting d5,19 in 2nd round
        if (bMulti && bNaito) c1 &= ~(uint)(1 << 13);
        x[2] = Unround1Operation(c0, d1, a1, b0, c1, 11);

        //b1,7 = 1, b1,8 = 0, b1,11 = 0, b1,26 = 0
        b1 = Round1Operation(b0, c1, d1, a1, x[3], 19);
        b1 |= (1 << 6);
        b1 &= ~(uint)((1 << 7) | (1 << 10) | (1 << 25));
        //extra condition to allow correcting d5,19 in 2nd round
        if (bMulti && bNaito) b1 &= ~(uint)(1 << 13);
        //extra condition to allow correcting a6,29, a6,30, a6,32 in 2nd round
        if (bMulti) b1 |= (1 << 0) | (uint)(bNaito ? (1 << 1) : 0) | (1 << 3);
        x[3] = Unround1Operation(b0, c1, d1, a1, b1, 19);

        //a2,8 = 1, a2,11 = 1, a2,26 = 0, a2,14 = b1,14
        a2 = Round1Operation(a1, b1, c1, d1, x[4], 3);
        a2 |= (1 << 7) | (1 << 10);
        a2 &= ~(uint)(1 << 25);
        a2 ^= (a2 & (1 << 13)) ^ (b1 & (1 << 13));
        //extra condition to allow correcting c5,26, c5,27, c5,29, c5,31 in 2nd round
        if (bMulti) a2 ^= (a2 & (1 << (25 - 9))) ^ (b1 & (1 << (25 - 9))) ^ (a2 & (1 << (26 - 9))) ^ (b1 & (1 << (26 - 9))) ^ (bNaito ? (a2 & (1 << (30 - 9))) ^ (b1 & (1 << (30 - 9))) : (a2 & (1 << (28 - 9))) ^ (b1 & (1 << (28 - 9))) ^ (a2 & (1 << (31 - 9))) ^ (b1 & (1 << (31 - 9))));
        x[4] = Unround1Operation(a1, b1, c1, d1, a2, 3);

        //d2,14 = 0, d2,19 = a2,19, d2,20 = a2,20, d2,21 = a2,21, d2,22 = a2,22, d2,26 = 1
        d2 = Round1Operation(d1, a2, b1, c1, x[5], 7);
        d2 &= ~(uint)(1 << 13);
        d2 |= (1 << 25);
        d2 ^= (d2 & (1 << 18)) ^ (a2 & (1 << 18)) ^ (d2 & (1 << 19)) ^ (a2 & (1 << 19)) ^ (d2 & (1 << 20)) ^ (a2 & (1 << 20)) ^ (d2 & (1 << 21)) ^ (a2 & (1 << 21));
        //extra condition to allow correcting c5,26, c5,27, c5,29, c5,31 in 2nd round
        //(d2 & (1 << 19)) ^ (a2 & (1 << 19)) conflicts with (1 << (28 - 9))
        //if (bMulti) d2 &= ~(uint)((1 << (25 - 9)) | (1 << (26 - 9)) | (bNaito ? 0 : (1 << (28 - 9)) | (1 << (31 - 9))));
        if (bMulti) d2 &= ~(uint)((1 << (25 - 9)) | (1 << (26 - 9)) | (bNaito ? 0 : (1 << (31 - 9))));
        //extra condition to allow correcting c6,32 in 2nd round
        //(1 << (31 - 9)) conflicts with (d2 & (1 << 22)) ^ (a2 & (1 << 22))
        //unfortunately not knowing whether to correct for c5,32 or d2,32 makes a 3/8 chance of failure not 1/4 because of the additional case of when d2,23!=a2,23
        if (bMulti && bNaito) d2 ^= (d2 & (1 << 22)) ^ (a2 & (1 << 22));
        x[5] = Unround1Operation(d1, a2, b1, c1, d2, 7);

        //c2,13 = d2,13, c2,14 = 0, c2,15 = d2,15, c2,19 = 0, c2,20 = 0, c2,21 = 1, c2,22 = 0
        c2 = Round1Operation(c1, d2, a2, b1, x[6], 11);
        c2 &= ~(uint)((1 << 13) | (1 << 18) | (1 << 19) | (1 << 21));
        c2 |= (1 << 20);
        c2 ^= (c2 & (1 << 12)) ^ (d2 & (1 << 12)) ^ (c2 & (1 << 14)) ^ (d2 & (1 << 14));
        //extra condition to allow correcting c5,26, c5,27, c5,29, c5,31 in 2nd round
        if (bMulti) c2 &= ~(uint)((1 << (25 - 9)) | (1 << (26 - 9)) | (bNaito ? 0 : (1 << (28 - 9)) | (1 << (31 - 9))));
        //extra condition to allow correcting c6,32 in 2nd round
        if (bMulti) c2 &= ~(uint)(1 << 22);
        x[6] = Unround1Operation(c1, d2, a2, b1, c2, 11);

        //b2,13 = 1, b2,14 = 1, b2,15 = 0, b2,17 = c2,17, b2,19 = 0, b2,20 = 0, b2,21 = 0, b2,22 = 0
        b2 = Round1Operation(b1, c2, d2, a2, x[7], 19);
        b2 |= (1 << 12) | (1 << 13);
        b2 &= ~(uint)((1 << 14) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21));
        b2 ^= (b2 & (1 << 16)) ^ (c2 & (1 << 16));
        //extra condition to allow correcting c5,26, c5,27, c5,29, c5,31 in 2nd round
        //(b2 & (1 << 16)) ^ (c2 & (1 << 16)) conflicts with (1 << (25 - 9))
        if (bMulti) b2 &= ~(uint)((1 << (25 - 9)) | (1 << (26 - 9)) | (bNaito ? 0 : (1 << (28 - 9)) | (1 << (31 - 9))));
        //extra condition to allow correcting d6,29 in 2nd round
        if (bMulti) b2 |= (1 << 30);
        //extra condition to allow correcting c6,32 in 2nd round
        if (bMulti) b2 &= ~(uint)(1 << 22);
        x[7] = Unround1Operation(b1, c2, d2, a2, b2, 19);

        //a3,13 = 1, a3,14 = 1, a3,15 = 1, a3,17 = 0, a3,19 = 0, a3,20 = 0, a3,21 = 0, a3,23 = b2,23, a3,22 = 1, a3,26 = b2,26
        a3 = A3Target(Round1Operation(a2, b2, c2, d2, x[8], 3), b2);
        x[8] = Unround1Operation(a2, b2, c2, d2, a3, 3);

        //d3,13 = 1, d3,14 = 1, d3,15 = 1, d3,17 = 0, d3,20 = 0, d3,21 = 1, d3,22 = 1, d3,23 = 0, d3,26 = 1, d3,30 = a3,30
        d3 = D3Target(Round1Operation(d2, a3, b2, c2, x[9], 7), a3, bMulti);
        x[9] = Unround1Operation(d2, a3, b2, c2, d3, 7);

        //c3,17 = 1, c3,20 = 0, c3,21 = 0, c3,22 = 0, c3,23 = 0, c3,26 = 0, c3,30 = 1, c3,32 = d3,32
        c3 = C3Target(Round1Operation(c2, d3, a3, b2, x[10], 11), d3, bMulti, bNaito);
        x[10] = Unround1Operation(c2, d3, a3, b2, c3, 11);

        //b3 uses 7 + 5 = 12 not 13 but b3,29 comes from a4,29 and d4,29 - b3,16, b3,17, b3,19, b3,20, b3,21, b3,22, b3,23, b3,26, b3,27, b3,28, b3,29, b3,30, b3,32
        //b3,20 = 0, b3,21 = 1, b3,22 = 1, b3,23 = c3,23, b3,26 = 1, b3,30 = 0, b3,32 = 0
        b3 = B3Target(Round1Operation(b2, c3, d3, a3, x[11], 19), c3, bMulti);
        x[11] = Unround1Operation(b2, c3, d3, a3, b3, 19);

        //a4,23 = 0, a4,26 = 0, a4,27 = b3,27, a4,29 = b3,29, a4,30 = 1, a4,32 = 0
        a4 = A4Target(Round1Operation(a3, b3, c3, d3, x[12], 3), b3, bMulti, bNaito);
        x[12] = Unround1Operation(a3, b3, c3, d3, a4, 3);

        //d4,23 = 0, d4,26 = 0, d4,27 = 1, d4,29 = 1, d4,30 = 0, d4,32 = 1
        d4 = Round1Operation(d3, a4, b3, c3, x[13], 7);
        d4 &= ~(uint)((1 << 22) | (1 << 25) | (1 << 29));
        d4 |= (1 << 26) | (1 << 28) | ((uint)1 << 31);
        //extra condition to allow correcting c5,29, c5,32 in 2nd round
        if (bMulti && bNaito) d4 ^= (d4 & (1 << 19)) ^ (a4 & (1 << 19)) ^ (d4 & (1 << 21)) ^ (a4 & (1 << 21));
        //extra condition to allow correcting b5,30 in 2nd round
        if (bMulti) d4 |= (1 << 16);
        //extra conditions to allow 3rd round corrections in x[11]
        //if (bMulti && bNaito) d4 &= ~(uint)((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30));
        if (bMulti && bNaito) d4 |= NaitoShieldMask;
        x[13] = Unround1Operation(d3, a4, b3, c3, d4, 7);

        //c4,19 = d4,19, c4,23 = 1, c4,26 = 1, c4,27 = 0, c4,29 = 0, c4,30 = 0
        c4 = Round1Operation(c3, d4, a4, b3, x[14], 11);
        c4 &= ~(uint)((1 << 26) | (1 << 28) | (1 << 29));
        c4 |= (1 << 22) | (1 << 25);
        c4 ^= (c4 & (1 << 18)) ^ (d4 & (1 << 18));
        //extra condition to allow correcting c5,29, c5,32 in 2nd round
        if (bMulti && bNaito) c4 &= ~(uint)((1 << 19) | (1 << 21));
        x[14] = Unround1Operation(c3, d4, a4, b3, c4, 11);

        //b4,19 = 0, b4,26 = c4,26 = 1, b4,27 = 1, b4,29 = 1, b4,30 = 0
        b4 = Round1Operation(b3, c4, d4, a4, x[15], 19);
        b4 |= (1 << 25) | (1 << 26) | (1 << 28);
        b4 &= ~(uint)((1 << 18) | (1 << 29));
        b4 ^= (b4 & (1 << 25)) ^ (c4 & (1 << 25));
        //newly discovered condition: b4,32 = c4,32
        if (bNaito) b4 ^= (b4 & ((uint)1 << 31)) ^ (c4 & ((uint)1 << 31));
        //extra condition to allow correcting c5,29, c5,32 in 2nd round
        if (bMulti && bNaito) b4 ^= (b4 & (1 << 19)) ^ (d4 & (1 << 19)) ^ (b4 & (1 << 21)) ^ (d4 & (1 << 21));
        x[15] = Unround1Operation(b3, c4, d4, a4, b4, 19);
        stageObserver?.Invoke("first_round", SnapshotWordsManual(x));
        //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
        //    throw new ArgumentException();

        if (!bMulti) return SnapshotWordsManual(x);

        //round/step 2 and 3 - multi-step modification
        //must not "stomp" on the first round conditions
        uint[] saveX = new uint[16];
        Array.Copy(x, saveX, 16);
        ulong n = 0;
        do
        {
            if (!bNaito && n != 0)
            {
                //return null;
                Array.Copy(saveX, x, 16);
                a1 = Round1Operation(a0, b0, c0, d0, x[0], 3);
                d1 = Round1Operation(d0, a1, b0, c0, x[1], 7);
                c1 = Round1Operation(c0, d1, a1, b0, x[2], 11);
                b1 = Round1Operation(b0, c1, d1, a1, x[3], 19);
                a2 = Round1Operation(a1, b1, c1, d1, x[4], 3);
                d2 = Round1Operation(d1, a2, b1, c1, x[5], 7);
                c2 = Round1Operation(c1, d2, a2, b1, x[6], 11);
                b2 = Round1Operation(b1, c2, d2, a2, x[7], 19);
                a3 = Round1Operation(a2, b2, c2, d2, x[8], 3);
                d3 = Round1Operation(d2, a3, b2, c2, x[9], 7);
                c3 = Round1Operation(c2, d3, a3, b2, x[10], 11);
                b3 = Round1Operation(b2, c3, d3, a3, x[11], 19);
                a4 = Round1Operation(a3, b3, c3, d3, x[12], 3);
                d4 = Round1Operation(d3, a4, b3, c3, x[13], 7);
                x[14] ^= (uint)(n & 0xFFFFFFFF);
                x[15] ^= (uint)(n >> 32); //deliberate as we need to try to solve b4 condition without waiting 0xFFFFFFFF iterations
                //c4,19 = d4,19, c4,23 = 1, c4,26 = 1, c4,27 = 0, c4,29 = 0, c4,30 = 0
                c4 = Round1Operation(c3, d4, a4, b3, x[14], 11);
                c4 &= ~(uint)((1 << 26) | (1 << 28) | (1 << 29));
                c4 |= (1 << 22) | (1 << 25);
                c4 ^= (c4 & (1 << 18)) ^ (d4 & (1 << 18));
                //extra condition to allow correcting c5,29, c5,32 in 2nd round
                //if (bMulti && bNaito) c4 &= ~(uint)((1 << 19) | (1 << 21));
                x[14] = Unround1Operation(c3, d4, a4, b3, c4, 11);

                //b4,19 = 0, b4,26 = c4,26 = 1, b4,27 = 1, b4,29 = 1, b4,30 = 0
                b4 = Round1Operation(b3, c4, d4, a4, x[15], 19);
                b4 |= (1 << 25) | (1 << 26) | (1 << 28);
                b4 &= ~(uint)((1 << 18) | (1 << 29));
                b4 ^= (b4 & (1 << 25)) ^ (c4 & (1 << 25));
                //newly discovered condition: b4,32 = c4,32
                //if (bNaito) b4 ^= (b4 & ((uint)1 << 31)) ^ (c4 & ((uint)1 << 31));
                //extra condition to allow correcting c5,29, c5,32 in 2nd round
                //if (bMulti && bNaito) b4 ^= (b4 & (1 << 19)) ^ (d4 & (1 << 19)) ^ (b4 & (1 << 21)) ^ (d4 & (1 << 21));
                x[15] = Unround1Operation(b3, c4, d4, a4, b4, 19);
                //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
                //    throw new ArgumentException();
            }
            if (!bNaito) {
                n++;
                if (n == 0) return null; //nothing found after 2^64 search...
            }
            //a5,19 = c4,19, a5,26 = 1, a5,27 = 0, a5,29 = 1, a5,32 = 1
            //must do these in exact order as arithmetic over and underflows must be handled
            a5 = Round2Operation(a4, b4, c4, d4, x[0], 3);
            //d5 = Round2Operation(d4, a5, b4, c4, x[4], 5);
            //c5 = Round2Operation(c4, d5, a5, b4, x[8], 9);
            //b5 = Round2Operation(b4, c5, d5, a5, x[12], 13);
            //a6 = Round2Operation(a5, b5, c5, d5, x[1], 3);
            //d6 = Round2Operation(d5, a6, b5, c5, x[5], 5);
            //c6 = Round2Operation(c5, d6, a6, b5, x[9], 9);
            //b6 = Round2Operation(b5, c6, d6, a6, x[13], 13);
            //a7 = Round2Operation(a6, b6, c6, d6, x[2], 3);
            //d7 = Round2Operation(d6, a7, b6, c6, x[6], 5);
            //c7 = Round2Operation(c6, d7, a7, b6, x[10], 9);
            //b7 = Round2Operation(b6, c7, d7, a7, x[14], 13);
            //a8 = Round2Operation(a7, b7, c7, d7, x[3], 3);
            //d8 = Round2Operation(d7, a8, b7, c7, x[7], 5);
            //c8 = Round2Operation(c7, d8, a8, b7, x[11], 9);
            //b8 = Round2Operation(b7, c8, d8, a8, x[15], 13);

            int[] a5mods = bNaito ? new int[] { 18, 19, 21, 25, 26, 28, 31 } : new int[] { 18, 25, 26, 28, 31 };
            foreach (int i in a5mods) {
                if (i == 18 && (a5 & (1 << 18)) == (c4 & (1 << 18)) ||
                    i == 19 && (a5 & (1 << 19)) == (b4 & (1 << 19)) || //extra conditions to allow correcting c5,29, c5,32
                    i == 21 && (a5 & (1 << 21)) == (b4 & (1 << 21)) ||
                    i == 25 && (a5 & (1 << 25)) != 0 ||
                    i == 26 && (a5 & (1 << 26)) == 0 ||
                    i == 28 && (a5 & (1 << 28)) != 0 ||
                    i == 31 && (a5 & ((uint)1 << 31)) != 0) continue;
                x[0] = ((a1 & (1 << i)) == 0) ? x[0] + (uint)(1 << (i - 3)) : x[0] - (uint)(1 << (i - 3));
                a1 = Round1Operation(a0, b0, c0, d0, x[0], 3);
                x[1] = Unround1Operation(d0, a1, b0, c0, d1, 7);
                x[2] = Unround1Operation(c0, d1, a1, b0, c1, 11);
                x[3] = Unround1Operation(b0, c1, d1, a1, b1, 19);
                x[4] = Unround1Operation(a1, b1, c1, d1, a2, 3);
                a5 = Round2Operation(a4, b4, c4, d4, x[0], 3);
                //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
                //    throw new ArgumentException();
            }
            //if (!VerifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 1))
            //    throw new ArgumentException();

            //d5,19 = a5,19, d5,26 = b4,26, d5,27 = b4,27, d5,29 = b4,29, d5,32 = b4,32
            stageObserver?.Invoke("after_a5", SnapshotWordsManual(x));
            d5 = Round2Operation(d4, a5, b4, c4, x[4], 5);
            int[] d5mods = new int[] { 18, 25, 26, 28, 31 };
            foreach (int i in d5mods)
            {
                if (i == 18 && (d5 & (1 << 18)) == (a5 & (1 << 18)) ||
                    i == 25 && (d5 & (1 << 25)) == (b4 & (1 << 25)) ||
                    i == 26 && (d5 & (1 << 26)) == (b4 & (1 << 26)) ||
                    i == 28 && (d5 & (1 << 28)) == (b4 & (1 << 28)) ||
                    i == 31 && (d5 & ((uint)1 << 31)) == (b4 & ((uint)1 << 31))) continue;
                if (bNaito && i == 18) {
                    const uint mask = 1u << 13;
                    if ((a1 & mask) != (b0 & mask) || (c1 & mask) != 0 ||
                        (b1 & mask) != 0)
                        return null;
                    uint oldD1 = d1;
                    uint oldD5 = d5;
                    int direction = (d1 & mask) == 0 ? 1 : -1;
                    x[1] = unchecked(x[1] + (uint)(direction * (1 << 6)));
                    d1 = Round1Operation(d0, a1, b0, c0, x[1], 7);
                    x[4] = unchecked(x[4] - (uint)(direction * (1 << 13)));
                    x[5] = unchecked(x[5] - (uint)(direction * (1 << 13)));
                    if ((d1 ^ oldD1) != mask ||
                        Round1Operation(c0, d1, a1, b0, x[2], 11) != c1 ||
                        Round1Operation(b0, c1, d1, a1, x[3], 19) != b1 ||
                        Round1Operation(a1, b1, c1, d1, x[4], 3) != a2 ||
                        Round1Operation(d1, a2, b1, c1, x[5], 7) != d2 ||
                        Round2Operation(a4, b4, c4, d4, x[0], 3) != a5)
                        return null;
                    uint correctedD5 = Round2Operation(d4, a5, b4, c4, x[4], 5);
                    if (((correctedD5 ^ oldD5) & (1u << 18)) == 0 ||
                        ((correctedD5 ^ a5) & (1u << 18)) != 0)
                        return null;
                } else {
                    x[4] = ((a2 & (1 << (i - 2))) == 0) ? x[4] + (uint)(1 << (i - 5)) : x[4] - (uint)(1 << (i - 5));
                    a2 = Round1Operation(a1, b1, c1, d1, x[4], 3);
                    x[5] = Unround1Operation(d1, a2, b1, c1, d2, 7);
                    x[6] = Unround1Operation(c1, d2, a2, b1, c2, 11);
                    x[7] = Unround1Operation(b1, c2, d2, a2, b2, 19);
                    x[8] = Unround1Operation(a2, b2, c2, d2, a3, 3);
                }
                d5 = Round2Operation(d4, a5, b4, c4, x[4], 5);
                //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
                //    throw new ArgumentException();
            }
            //if (!VerifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 2))
            //    throw new ArgumentException();

            //c5,26 = d5,26, c5,27 = d5,27, c5,29 = d5,29, c5,30 = d5,30, c5,32 = d5,32
            stageObserver?.Invoke("before_c5", SnapshotWordsManual(x));
            c5 = Round2Operation(c4, d5, a5, b4, x[8], 9);
            int[] c5mods = bNaito ? new int[] { 25, 26, 28, 29, 30, 31 } :
                new int[] { 25, 26, 28, 29, 31 };
            //bool bContinue = false;
            foreach (int i in c5mods)
            {
                if (i == 25 && (c5 & (1 << 25)) == (d5 & (1 << 25)) ||
                    i == 26 && (c5 & (1 << 26)) == (d5 & (1 << 26)) ||
                    i == 28 && (c5 & (1 << 28)) == (d5 & (1 << 28)) ||
                    i == 29 && (c5 & (1 << 29)) == (d5 & (1 << 29)) ||
                    i == 30 && (c5 & (1 << 30)) != 0 ||
                    i == 31 && (c5 & (1 << 31)) == (d5 & (1 << 31)))
                {
                    if (i != 31) stageObserver?.Invoke($"c5_{i}", SnapshotWordsManual(x));
                    continue;
                }
                if (i == 29 || i == 30)
                {
                    uint oldA3 = a3;
                    x[8] = ((a3 & ((uint)1 << (i - 6))) == 0) ? x[8] + ((uint)1 << (i - 9)) : x[8] - ((uint)1 << (i - 9));
                    a3 = Round1Operation(a2, b2, c2, d2, x[8], 3);
                    x[9] = Unround1Operation(d2, a3, b2, c2, d3, 7);
                    x[10] = Unround1Operation(c2, d3, a3, b2, c3, 11);
                    x[11] = Unround1Operation(b2, c3, d3, a3, b3, 19);
                    x[12] = Unround1Operation(a3, b3, c3, d3, a4, 3);
                    if ((a3 ^ oldA3) != (1u << (i - 6)) ||
                        Round1Operation(d2, a3, b2, c2, x[9], 7) != d3 ||
                        Round1Operation(c2, d3, a3, b2, x[10], 11) != c3 ||
                        Round1Operation(b2, c3, d3, a3, x[11], 19) != b3 ||
                        Round1Operation(a3, b3, c3, d3, x[12], 3) != a4 ||
                        Round2Operation(a4, b4, c4, d4, x[0], 3) != a5 ||
                        Round2Operation(d4, a5, b4, c4, x[4], 5) != d5)
                        return null;
                    uint correctedC5 = Round2Operation(c4, d5, a5, b4, x[8], 9);
                    if ((i == 29 && (correctedC5 & (1u << 29)) != (d5 & (1u << 29))) ||
                        (i == 30 && (correctedC5 & (1u << 30)) == 0))
                        return null;
                } else if ((i == 28 || i == 31) && bNaito) {
                    // Four selector shields make m14 change exactly one c4
                    // bit; Table 3's high-bit route also needs a carry.
                    uint bit = 1u << (i == 28 ? 19 : 21);
                    if ((c4 & bit) != 0 || (d4 & bit) != (a4 & bit) ||
                        (b4 & bit) != (d4 & bit) || (a5 & bit) != (b4 & bit) ||
                        (i == 31 && (c5 & (1u << 30)) == 0))
                        return null;
                    if (i == 28) x[14] += ((uint)1 << (i - 20));
                    else x[14] += ((uint)1 << (i - 21));
                    c4 = Round1Operation(c3, d4, a4, b3, x[14], 11);
                    if (Round1Operation(b3, c4, d4, a4, x[15], 19) != b4 ||
                        Round2Operation(a4, b4, c4, d4, x[0], 3) != a5 ||
                        Round2Operation(d4, a5, b4, c4, x[4], 5) != d5)
                        return null;
                    c5 = Round2Operation(c4, d5, a5, b4, x[8], 9);
                    if ((c5 & (1u << i)) != (d5 & (1u << i)))
                        return null;
                } else {
                    if (i != 25 && i != 26)
                        return null;
                    uint bit = 1u << (i - 9);
                    if ((d2 & bit) != 0 || (c2 & bit) != 0 || (b2 & bit) != 0)
                        return null;
                    uint oldD2 = d2;
                    x[5] += (uint)(1 << (i - 16));
                    d2 = Round1Operation(d1, a2, b1, c1, x[5], 7);
                    x[6] = Unround1Operation(c1, d2, a2, b1, c2, 11);
                    x[8] -= bit;
                    x[9] -= bit;
                    if ((d2 ^ oldD2) != bit ||
                        Round1Operation(c1, d2, a2, b1, x[6], 11) != c2 ||
                        Round1Operation(b1, c2, d2, a2, x[7], 19) != b2 ||
                        Round1Operation(a2, b2, c2, d2, x[8], 3) != a3 ||
                        Round1Operation(d2, a3, b2, c2, x[9], 7) != d3 ||
                        Round2Operation(a4, b4, c4, d4, x[0], 3) != a5 ||
                        Round2Operation(d4, a5, b4, c4, x[4], 5) != d5)
                        return null;
                    uint correctedC5 = Round2Operation(c4, d5, a5, b4, x[8], 9);
                    if ((correctedC5 & (1u << i)) != (d5 & (1u << i)))
                        return null;
                }
                c5 = Round2Operation(c4, d5, a5, b4, x[8], 9);
                if (i != 31) stageObserver?.Invoke($"c5_{i}", SnapshotWordsManual(x));
                //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
                //    throw new ArgumentException();
            }
            //if (bContinue) continue;
            //c5,26 when not equal to d5,19 and c5,29 are stomping on first round conditions and must have more modifications to correct
            //if (!VerifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 3))
            //    throw new ArgumentException();

            //b5,29 = c5,29, b5,30 = 1, b5,32 = 0
            stageObserver?.Invoke("after_c5", SnapshotWordsManual(x));
            b5 = Round2Operation(b4, c5, d5, a5, x[12], 13);
            int[] b5mods = new int[] { 28, 29, 31 };
            foreach (int i in b5mods)
            {
                if (i == 28 && (b5 & (1 << 28)) == (c5 & (1 << 28)) ||
                    i == 29 && (b5 & (1 << 29)) != 0 ||
                    i == 31 && (b5 & ((uint)1 << 31)) == 0)
                {
                    if (i != 31) stageObserver?.Invoke($"b5_{i}", SnapshotWordsManual(x));
                    continue;
                }
                if (i == 29) {
                    uint oldB5 = b5;
                    uint oldB3 = b3;
                    const uint mask = 1u << 16;
                    if ((b3 & mask) != 0 || (a4 & mask) != 0 || (d4 & mask) == 0 ||
                        (c3 & mask) == 0 || (d3 & mask) != 0)
                        return null;
                    x[11] += (1 << 29);
                    //x[11] = (b3 & (1 << 16)) == 0 ? x[11] + (1 << 29) : x[11] - (1 << 29);
                    //x[12] = (b3 & (1 << 16)) == 0 ? x[12] - (1 << 16) : x[12] + (1 << 16);
                    //x[15] = (b3 & (1 << 16)) == 0 ? x[15] - (1 << 16) : x[15] + (1 << 16);
                    b3 = Round1Operation(b2, c3, d3, a3, x[11], 19);
                    x[12] -= (1 << 16);
                    x[15] -= (1 << 16);
                    if (b3 != unchecked(oldB3 + mask) ||
                        Round1Operation(a3, b3, c3, d3, x[12], 3) != a4 ||
                        Round1Operation(d3, a4, b3, c3, x[13], 7) != d4 ||
                        Round1Operation(c3, d4, a4, b3, x[14], 11) != c4 ||
                        Round1Operation(b3, c4, d4, a4, x[15], 19) != b4 ||
                        Round2Operation(a4, b4, c4, d4, x[0], 3) != a5 ||
                        Round2Operation(d4, a5, b4, c4, x[4], 5) != d5 ||
                        Round2Operation(c4, d5, a5, b4, x[8], 9) != c5 ||
                        ((oldB5 ^ Round2Operation(b4, c5, d5, a5, x[12], 13)) &
                            (1u << 29)) == 0)
                        return null;
                } else {
                    uint oldB5 = b5;
                    uint mask = 1u << (i - 13);
                    if ((c3 & mask) != 0 || ((d3 ^ a3) & mask) != 0 ||
                        (b3 & mask) == 0 || (a4 & mask) == 0)
                        return null;
                    x[10] += ((uint)1 << (i - 24));
                    //x[10] = (c3 & ((uint)1 << (i - 13))) == 0 ? x[10] + ((uint)1 << (i - 24)) : x[10] - ((uint)1 << (i - 24));
                    //x[12] = (c3 & ((uint)1 << (i - 13))) == 0 ? x[12] - ((uint)1 << (i - 13)) : x[12] + ((uint)1 << (i - 13));
                    //x[14] = (c3 & ((uint)1 << (i - 13))) == 0 ? x[14] - ((uint)1 << (i - 13)) : x[14] + ((uint)1 << (i - 13));
                    c3 = Round1Operation(c2, d3, a3, b2, x[10], 11);
                    x[12] -= ((uint)1 << (i - 13));
                    x[14] -= ((uint)1 << (i - 13));
                    if (Round1Operation(b2, c3, d3, a3, x[11], 19) != b3 ||
                        Round1Operation(a3, b3, c3, d3, x[12], 3) != a4 ||
                        Round1Operation(d3, a4, b3, c3, x[13], 7) != d4 ||
                        Round1Operation(c3, d4, a4, b3, x[14], 11) != c4 ||
                        Round1Operation(b3, c4, d4, a4, x[15], 19) != b4 ||
                        Round2Operation(a4, b4, c4, d4, x[0], 3) != a5 ||
                        Round2Operation(d4, a5, b4, c4, x[4], 5) != d5 ||
                        Round2Operation(c4, d5, a5, b4, x[8], 9) != c5 ||
                        ((oldB5 ^ Round2Operation(b4, c5, d5, a5, x[12], 13)) &
                            (1u << i)) == 0)
                        return null;
                }
                b5 = Round2Operation(b4, c5, d5, a5, x[12], 13);
                if (i != 31) stageObserver?.Invoke($"b5_{i}", SnapshotWordsManual(x));
                //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
                ///    throw new ArgumentException();
            }
            //if (!VerifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 4))
            //    throw new ArgumentException();

            //a6,29 = 1, a6,32 = 1
            //newly discovered condition: a6,30 = 0
            stageObserver?.Invoke("after_b5", SnapshotWordsManual(x));
            a6 = Round2Operation(a5, b5, c5, d5, x[1], 3);
            int[] a6mods = bNaito ? new int[] { 28, 29, 31 } : new int[] { 28, 31 };
            foreach (int i in a6mods)
            {
                if (i == 28 && (a6 & (1 << 28)) != 0 ||
                    i == 29 && (a6 & (1 << 29)) == 0 ||
                    i == 31 && (a6 & ((uint)1 << 31)) != 0) continue;
                //if (!((b1 & (1 << ((i + 4) % 32))) != 0))
                //    throw new ArgumentException();
                x[1] = ((d1 & (1 << ((i + 4) % 32))) == 0) ? x[1] + (uint)(1 << (i - 3)) : x[1] - (uint)(1 << (i - 3));
                d1 = Round1Operation(d0, a1, b0, c0, x[1], 7);
                x[2] = Unround1Operation(c0, d1, a1, b0, c1, 11);
                x[3] = Unround1Operation(b0, c1, d1, a1, b1, 19);
                x[5] = Unround1Operation(d1, a2, b1, c1, d2, 7);
                a6 = Round2Operation(a5, b5, c5, d5, x[1], 3);
                //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
                //    throw new ArgumentException();
            }
            //if (!VerifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 5))
            //    throw new ArgumentException();

            //d6,29 = b5,29
            stageObserver?.Invoke("after_a6", SnapshotWordsManual(x));
            d6 = Round2Operation(d5, a6, b5, c5, x[5], 5);
            if ((d6 & (1 << 28)) != (b5 & (1 << 28)))
            {
                //if (!((b2 & (1 << 30)) != 0))
                //    throw new ArgumentException();
                x[5] = ((d2 & (1 << 30)) == 0) ? x[5] + (1 << 23) : x[5] - (1 << 23);
                d2 = Round1Operation(d1, a2, b1, c1, x[5], 7);
                d6 = Round2Operation(d5, a6, b5, c5, x[5], 5);
                x[6] = Unround1Operation(c1, d2, a2, b1, c2, 11);
                x[7] = Unround1Operation(b1, c2, d2, a2, b2, 19);
                x[9] = Unround1Operation(d2, a3, b2, c2, d3, 7);
            }
            //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
            //    throw new ArgumentException();
            //if (!VerifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 6))
            //    throw new ArgumentException();

            //c6,29 = d6,29, c6,30 = d6,30 + 1, c6,32 = d6,32 + 1
            stageObserver?.Invoke("after_d6", SnapshotWordsManual(x));
            c6 = Round2Operation(c5, d6, a6, b5, x[9], 9);
            int[] c6mods = new int[] { 28, 29 };
            foreach (int i in c6mods)
            {
                if (i == 28 && (c6 & (1 << 28)) == (d6 & (1 << 28)) ||
                    i == 29 && (c6 & (1 << 29)) != (d6 & (1 << 29))) continue;
                //if (!((b3 & (1 << (i - 2))) != 0))
                //    throw new ArgumentException();
                x[9] = ((d3 & (1 << (i - 2))) == 0) ? x[9] + (uint)(1 << (i - 9)) : x[9] - (uint)(1 << (i - 9));
                d3 = Round1Operation(d2, a3, b2, c2, x[9], 7);
                x[10] = Unround1Operation(c2, d3, a3, b2, c3, 11);
                x[11] = Unround1Operation(b2, c3, d3, a3, b3, 19);
                x[13] = Unround1Operation(d3, a4, b3, c3, d4, 7);
                c6 = Round2Operation(c5, d6, a6, b5, x[9], 9);
                //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
                //    throw new ArgumentException();
            }
            if ((c6 & (1 << 31)) == (d6 & (1 << 31)))
            {
                //if (!((c2 & (1 << 22)) == 0 && (!bNaito || (d2 & (1 << 22)) == (a2 & (1 << 22))) && (b2 & (1 << 22)) == 0))
                //    throw new ArgumentException();
                if (!bNaito && !((d2 & (1 << 22)) == (a2 & (1 << 22)))) {
                    //if c5,32 and c6,32 are both corrected, an error will occur need to detect and return...
                    return null;
                    //continue;
                }
                x[6] = (c2 & (1 << 22)) == 0 ? x[6] + (1 << 11) : x[6] - (1 << 11);
                c2 = Round1Operation(c1, d2, a2, b1, x[6], 11);
                x[9] -= (1 << 22);
                c6 = Round2Operation(c5, d6, a6, b5, x[9], 9);
                x[10] -= (1 << 22);
            }
            //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito))
            //    throw new ArgumentException();

            stageObserver?.Invoke("after_c6", SnapshotWordsManual(x));
            b6 = Round2Operation(b5, c6, d6, a6, x[13], 13);
            a7 = Round2Operation(a6, b6, c6, d6, x[2], 3);
            d7 = Round2Operation(d6, a7, b6, c6, x[6], 5);
            c7 = Round2Operation(c6, d7, a7, b6, x[10], 9);
            b7 = Round2Operation(b6, c7, d7, a7, x[14], 13);
            a8 = Round2Operation(a7, b7, c7, d7, x[3], 3);
            d8 = Round2Operation(d7, a8, b7, c7, x[7], 5);
            c8 = Round2Operation(c7, d8, a8, b7, x[11], 9);
            b8 = Round2Operation(b7, c8, d8, a8, x[15], 13);
            a9 = Round3Operation(a8, b8, c8, d8, x[0], 3);
            d9 = Round3Operation(d8, a9, b8, c8, x[8], 9);
            c9 = Round3Operation(c8, d9, a9, b8, x[4], 11);
            b9 = Round3Operation(b8, c9, d9, a9, x[12], 15);
            a10 = Round3Operation(a9, b9, c9, d9, x[2], 3);
            //if (!VerifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 7))
            //    throw new ArgumentException();

            if ((bNaito || (b4 & ((uint)1 << 31)) == (c4 & ((uint)1 << 31)) && ((a6 & (1 << 29)) == 0)) && ((b9 & ((uint)1 << 31)) != 0 && (a10 & ((uint)1 << 31)) != 0))
                return SnapshotWordsManual(x);
        } while (!bNaito);
        if (bNaito)
        {
            //...round 3 modifications for exact collision not known how to hold without stomping on rounds 1 and 2
            //for all values except b3,20, b3,21, b3,22, b3,23, b3,26, b3,27, b3,28, b3,29, b3,30, b3,32 + b3,16, b3,17, b3,19
            //cannot stomp on these first round bit positions either: 10, 12, 29 + 7, 9, 10, 28, 31 + 0, 3, 7, 9, 12, 29
            int[] permutebits = new int[] { 4, 5, 11, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 30 }; //b3 free bit indexes: { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 17, 23, 24, 30 };
            uint b3save = b3, x11save = x[11], x15save = x[15];
            stageObserver?.Invoke("fallback", SnapshotWordsManual(x));
            //if (!((c3 & ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30))) ==
            //     (d3 & ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30))) &&
            //     (a4 & ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30))) == 0 &&
            //     (d4 & ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 23) | (1 << 24) | (1 << 30))) != 0))
            //    throw new ArgumentException();
            for (int i = 1; i < (1 << 19); i++) {
                for (int c = 0; c < 19; c++) {
                    if ((i & (1 << c)) != 0)
                    {
                        //if (!((c3 & ((uint)1 << ((19 + permutebits[c]) % 32))) == (d3 & ((uint)1 << ((19 + permutebits[c]) % 32))) && (a4 & ((uint)1 << ((19 + permutebits[c]) % 32))) == 0 && (d4 & ((uint)1 << ((19 + permutebits[c]) % 32))) != 0))
                        //    throw new ArgumentException();
                        x[11] = (b3 & ((uint)1 << ((19 + permutebits[c]) % 32))) == 0 ? x[11] + ((uint)1 << (permutebits[c])) : x[11] - ((uint)1 << (permutebits[c]));
                        b3 = Round1Operation(b2, c3, d3, a3, x[11], 19);
                        //c4 = ROL(c3 + ((d4 & a4) | (~d4 & b3)) + x[14], 11) //d4 should be set not unset like the paper shows or this will fail
                        //c4 = Round1Operation(c3, d4, a4, b3, x[14], 11);
                        x[15] = Unround1Operation(b3, c4, d4, a4, b4, 19);
                    }
                }
                c8 = Round2Operation(c7, d8, a8, b7, x[11], 9);
                b8 = Round2Operation(b7, c8, d8, a8, x[15], 13);
                //if (!VerifyConditions(x, a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3, a4, b4, c4, d4, bMulti, bNaito) ||
                //    !VerifyConditions2(x, a0, b0, c0, d0, a5, b5, c5, d5, a6, b6, c6, d6, a7, b7, c7, d7, a8, b8, c8, d8, bNaito, 7))
                //{
                //    throw new ArgumentException();
                //}
                a9 = Round3Operation(a8, b8, c8, d8, x[0], 3);
                d9 = Round3Operation(d8, a9, b8, c8, x[8], 9);
                c9 = Round3Operation(c8, d9, a9, b8, x[4], 11);
                //b9,32 = 1
                b9 = Round3Operation(b8, c9, d9, a9, x[12], 15);
                //a10,32 = 1
                a10 = Round3Operation(a9, b9, c9, d9, x[2], 3);
                if (((b9 & ((uint)1 << 31)) != 0 && (a10 & ((uint)1 << 31)) != 0)) return SnapshotWordsManual(x);
                b3 = b3save;
                x[11] = x11save;
                x[15] = x15save;
            }
        }
        return null;
    }
}
