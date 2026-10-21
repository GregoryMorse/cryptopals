using System.Buffers.Binary;
using System.Numerics;

namespace Cryptopals.Set4;

/// <summary>Public-state continuation is intentional for these educational hashes.</summary>
public sealed class HashSpec
{
    private readonly uint[] _initial;
    internal Func<uint[], byte[], uint[]> Compress { get; }
    public string Name { get; }
    public bool BigEndian { get; }
    public int DigestSize => _initial.Length * 4;

    internal HashSpec(string name, uint[] initial, bool bigEndian, Func<uint[], byte[], uint[]> compress)
    {
        Name = name; _initial = (uint[])initial.Clone(); BigEndian = bigEndian; Compress = compress;
    }
    public HashContext New(uint[]? state = null, ulong processed = 0) =>
        new(this, state ?? _initial, processed);
    public byte[] Digest(byte[] data) => New().Update(data).Digest();
    public byte[] Resume(byte[] suffix, byte[] digest, ulong processed)
    {
        if (digest.Length != DigestSize) throw new ArgumentException("Digest has the wrong length.");
        uint[] state = Enumerable.Range(0, DigestSize / 4).Select(i => BigEndian
            ? BinaryPrimitives.ReadUInt32BigEndian(digest.AsSpan(i * 4, 4))
            : BinaryPrimitives.ReadUInt32LittleEndian(digest.AsSpan(i * 4, 4))).ToArray();
        return New(state, processed).Update(suffix).Digest();
    }
}

public sealed class HashContext
{
    private readonly HashSpec _spec;
    private uint[] _state;
    private ulong _processed;
    private byte[] _buffer = [];
    internal HashContext(HashSpec spec, uint[] state, ulong processed)
    {
        if (state.Length * 4 != spec.DigestSize || processed >= Hashes.Limit || processed % 64 != 0)
            throw new ArgumentException("Use valid state words and a complete-block byte count.");
        _spec = spec; _state = (uint[])state.Clone(); _processed = processed;
    }
    public HashContext Copy() => new(_spec, _state, _processed) { _buffer = (byte[])_buffer.Clone() };
    public HashContext Update(byte[] data)
    {
        if (_processed + (ulong)_buffer.Length + (ulong)data.Length >= Hashes.Limit)
            throw new ArgumentException("Hash byte count must stay below 2^61.");
        byte[] combined = [.. _buffer, .. data];
        int count = combined.Length / 64 * 64;
        for (int i = 0; i < count; i += 64)
            _state = _spec.Compress(_state, combined[i..(i + 64)]);
        _processed += (ulong)count;
        _buffer = combined[count..];
        return this;
    }
    public byte[] Digest()
    {
        byte[] final = [.. _buffer, .. Hashes.GluePadding(_processed + (ulong)_buffer.Length, _spec.BigEndian)];
        uint[] state = _state;
        for (int i = 0; i < final.Length; i += 64)
            state = _spec.Compress(state, final[i..(i + 64)]);
        byte[] result = new byte[_spec.DigestSize];
        for (int i = 0; i < state.Length; i++)
            if (_spec.BigEndian) BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(i * 4, 4), state[i]);
            else BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(i * 4, 4), state[i]);
        return result;
    }
}

public static class Hashes
{
    public const ulong Limit = 1UL << 61;
    public static readonly HashSpec Sha1 = new("SHA-1",
        [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0], true, Sha1Compress);
    public static readonly HashSpec Md4 = new("MD4",
        [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], false, Md4Compress);

    public static byte[] GluePadding(ulong length, bool bigEndian)
    {
        if (length >= Limit) throw new ArgumentException("Use a byte count below 2^61.");
        int zeroCount = (55 - (int)(length % 64) + 64) % 64;
        byte[] result = new byte[zeroCount + 9];
        result[0] = 0x80;
        if (bigEndian) BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(result.Length - 8), length * 8);
        else BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(result.Length - 8), length * 8);
        return result;
    }

    public static uint[] Sha1Compress(uint[] state, byte[] block)
    {
        if (state.Length != 5 || block.Length != 64)
            throw new ArgumentException("SHA-1 compression needs five words and one 64-byte block.");
        uint[] words = new uint[80];
        for (int i = 0; i < 16; i++)
            words[i] = BinaryPrimitives.ReadUInt32BigEndian(block.AsSpan(i * 4, 4));
        for (int i = 16; i < 80; i++)
            words[i] = BitOperations.RotateLeft(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1);
        (uint a, uint b, uint c, uint d, uint e) = (state[0], state[1], state[2], state[3], state[4]);
        for (int i = 0; i < 80; i++)
        {
            (uint f, uint constant) = i switch
            {
                < 20 => ((b & c) | (~b & d), 0x5a827999u),
                < 40 => (b ^ c ^ d, 0x6ed9eba1u),
                < 60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu),
                _ => (b ^ c ^ d, 0xca62c1d6u)
            };
            (a, b, c, d, e) = (unchecked(BitOperations.RotateLeft(a, 5) + f + e + words[i] + constant),
                a, BitOperations.RotateLeft(b, 30), c, d);
        }
        uint[] work = [a, b, c, d, e];
        return state.Zip(work, (old, value) => unchecked(old + value)).ToArray();
    }

    private static uint RotateLeftManual(uint word, int count) =>
        (word << count) | (word >> (32 - count));

    public static byte[] GluePaddingManual(ulong length, bool bigEndian)
    {
        if (length >= Limit) throw new ArgumentException("Use a byte count below 2^61.");
        int zeroCount = (55 - (int)(length % 64) + 64) % 64;
        byte[] result = new byte[zeroCount + 9];
        result[0] = 0x80;
        ulong bitLength = length * 8;
        for (int index = 0; index < 8; index++)
        {
            int position = bigEndian ? result.Length - 1 - index : result.Length - 8 + index;
            result[position] = (byte)(bitLength >> (index * 8));
        }
        return result;
    }

    public static uint[] Sha1CompressManual(uint[] state, byte[] block)
    {
        if (state.Length != 5 || block.Length != 64)
            throw new ArgumentException("SHA-1 compression needs five words and one 64-byte block.");
        uint[] words = new uint[80];
        for (int index = 0; index < 16; index++)
        {
            int offset = 4 * index;
            words[index] = ((uint)block[offset] << 24) | ((uint)block[offset + 1] << 16)
                | ((uint)block[offset + 2] << 8) | block[offset + 3];
        }
        for (int index = 16; index < 80; index++)
            words[index] = RotateLeftManual(words[index - 3] ^ words[index - 8]
                ^ words[index - 14] ^ words[index - 16], 1);
        (uint a, uint b, uint c, uint d, uint e) =
            (state[0], state[1], state[2], state[3], state[4]);
        for (int index = 0; index < 80; index++)
        {
            (uint function, uint constant) = index switch
            {
                < 20 => ((b & c) | (~b & d), 0x5a827999u),
                < 40 => (b ^ c ^ d, 0x6ed9eba1u),
                < 60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu),
                _ => (b ^ c ^ d, 0xca62c1d6u)
            };
            (a, b, c, d, e) =
                (unchecked(RotateLeftManual(a, 5) + function + e + words[index] + constant),
                a, RotateLeftManual(b, 30), c, d);
        }
        return [unchecked(state[0] + a), unchecked(state[1] + b),
            unchecked(state[2] + c), unchecked(state[3] + d), unchecked(state[4] + e)];
    }

    public static byte[] Sha1DigestManual(byte[] message)
    {
        byte[] padding = GluePaddingManual((ulong)message.Length, true);
        byte[] padded = new byte[checked(message.Length + padding.Length)];
        message.CopyTo(padded, 0);
        padding.CopyTo(padded, message.Length);
        uint[] state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
        for (int offset = 0; offset < padded.Length; offset += 64)
            state = Sha1CompressManual(state, padded[offset..(offset + 64)]);
        byte[] result = new byte[20];
        for (int word = 0; word < 5; word++)
            for (int digit = 0; digit < 4; digit++)
                result[4 * word + digit] = (byte)(state[word] >> (24 - digit * 8));
        return result;
    }

    public static byte[] Sha1ResumeManual(byte[] suffix, byte[] digest, ulong processed)
    {
        if (digest.Length != 20 || processed >= Limit || processed % 64 != 0)
            throw new ArgumentException("Use a SHA-1 tag and an aligned processed byte count.");
        if ((ulong)suffix.Length >= Limit - processed)
            throw new ArgumentException("Hash byte count must stay below 2^61.");
        uint[] state = new uint[5];
        for (int word = 0; word < 5; word++)
        {
            int offset = 4 * word;
            state[word] = ((uint)digest[offset] << 24) | ((uint)digest[offset + 1] << 16)
                | ((uint)digest[offset + 2] << 8) | digest[offset + 3];
        }
        byte[] padding = GluePaddingManual(processed + (ulong)suffix.Length, true);
        byte[] padded = new byte[checked(suffix.Length + padding.Length)];
        suffix.CopyTo(padded, 0);
        padding.CopyTo(padded, suffix.Length);
        for (int offset = 0; offset < padded.Length; offset += 64)
            state = Sha1CompressManual(state, padded[offset..(offset + 64)]);
        byte[] result = new byte[20];
        for (int word = 0; word < 5; word++)
            for (int digit = 0; digit < 4; digit++)
                result[4 * word + digit] = (byte)(state[word] >> (24 - digit * 8));
        return result;
    }

    public static uint[] Md4CompressManual(uint[] state, byte[] block)
    {
        if (state.Length != 4 || block.Length != 64)
            throw new ArgumentException("MD4 compression needs four words and one 64-byte block.");
        uint[] words = new uint[16];
        for (int index = 0; index < 16; index++)
        {
            int offset = 4 * index;
            words[index] = block[offset] | ((uint)block[offset + 1] << 8)
                | ((uint)block[offset + 2] << 16) | ((uint)block[offset + 3] << 24);
        }
        int[][] orders = [new int[16], new int[16],
            [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]];
        for (int index = 0; index < 16; index++)
        {
            orders[0][index] = index;
            orders[1][index] = 4 * (index % 4) + index / 4;
        }
        int[][] shifts = [[3, 7, 11, 19], [3, 5, 9, 13], [3, 9, 11, 15]];
        uint[] constants = [0, 0x5a827999, 0x6ed9eba1];
        (uint a, uint b, uint c, uint d) = (state[0], state[1], state[2], state[3]);
        for (int round = 0; round < 3; round++)
            for (int step = 0; step < 16; step++)
            {
                uint function = round switch
                {
                    0 => (b & c) | (~b & d),
                    1 => (b & c) | (b & d) | (c & d),
                    _ => b ^ c ^ d
                };
                (a, b, c, d) = (d,
                    RotateLeftManual(unchecked(a + function + words[orders[round][step]]
                        + constants[round]), shifts[round][step % 4]), b, c);
            }
        return [unchecked(state[0] + a), unchecked(state[1] + b),
            unchecked(state[2] + c), unchecked(state[3] + d)];
    }

    public static byte[] Md4DigestManual(byte[] message)
    {
        byte[] padding = GluePaddingManual((ulong)message.Length, false);
        byte[] padded = new byte[checked(message.Length + padding.Length)];
        message.CopyTo(padded, 0);
        padding.CopyTo(padded, message.Length);
        uint[] state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
        for (int offset = 0; offset < padded.Length; offset += 64)
            state = Md4CompressManual(state, padded[offset..(offset + 64)]);
        byte[] result = new byte[16];
        for (int word = 0; word < 4; word++)
            for (int digit = 0; digit < 4; digit++)
                result[4 * word + digit] = (byte)(state[word] >> (digit * 8));
        return result;
    }

    public static byte[] Md4ResumeManual(byte[] suffix, byte[] digest, ulong processed)
    {
        if (digest.Length != 16 || processed >= Limit || processed % 64 != 0)
            throw new ArgumentException("Use an MD4 tag and an aligned processed byte count.");
        if ((ulong)suffix.Length >= Limit - processed)
            throw new ArgumentException("Hash byte count must stay below 2^61.");
        uint[] state = new uint[4];
        for (int word = 0; word < 4; word++)
        {
            int offset = 4 * word;
            state[word] = digest[offset] | ((uint)digest[offset + 1] << 8)
                | ((uint)digest[offset + 2] << 16) | ((uint)digest[offset + 3] << 24);
        }
        byte[] padding = GluePaddingManual(processed + (ulong)suffix.Length, false);
        byte[] padded = new byte[checked(suffix.Length + padding.Length)];
        suffix.CopyTo(padded, 0);
        padding.CopyTo(padded, suffix.Length);
        for (int offset = 0; offset < padded.Length; offset += 64)
            state = Md4CompressManual(state, padded[offset..(offset + 64)]);
        byte[] result = new byte[16];
        for (int word = 0; word < 4; word++)
            for (int digit = 0; digit < 4; digit++)
                result[4 * word + digit] = (byte)(state[word] >> (digit * 8));
        return result;
    }

    public static uint[] Md4Compress(uint[] state, byte[] block)
    {
        if (state.Length != 4 || block.Length != 64)
            throw new ArgumentException("MD4 compression needs four words and one 64-byte block.");
        uint[] words = Enumerable.Range(0, 16)
            .Select(i => BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(i * 4, 4))).ToArray();
        int[][] orders =
        [
            Enumerable.Range(0, 16).ToArray(),
            Enumerable.Range(0, 16).Select(i => 4 * (i % 4) + i / 4).ToArray(),
            [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
        ];
        int[][] shifts = [[3, 7, 11, 19], [3, 5, 9, 13], [3, 9, 11, 15]];
        uint[] constants = [0, 0x5a827999, 0x6ed9eba1];
        (uint a, uint b, uint c, uint d) = (state[0], state[1], state[2], state[3]);
        for (int round = 0; round < 3; round++)
            for (int step = 0; step < 16; step++)
            {
                uint f = round switch
                {
                    0 => (b & c) | (~b & d),
                    1 => (b & c) | (b & d) | (c & d),
                    _ => b ^ c ^ d
                };
                (a, b, c, d) = (d, BitOperations.RotateLeft(unchecked(a + f + words[orders[round][step]]
                    + constants[round]), shifts[round][step % 4]), b, c);
            }
        return state.Zip(new[] { a, b, c, d }, (old, value) => unchecked(old + value)).ToArray();
    }
}
