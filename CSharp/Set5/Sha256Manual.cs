namespace Cryptopals.Set5;

/// <summary>FIPS 180-4 SHA-256 and RFC 2104 HMAC with explicit byte operations.</summary>
public static class Sha256Manual
{
    private static readonly uint[] Initial =
        [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
         0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    private static readonly uint[] K =
    [
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    ];

    private static uint RotateRight(uint word, int count) =>
        (word >> count) | (word << (32 - count));

    public static byte[] Padding(ulong length)
    {
        if (length >= 1UL << 61)
            throw new ArgumentException("SHA-256 input must have fewer than 2^61 bytes.");
        int zeros = (55 - (int)(length % 64) + 64) % 64;
        byte[] result = new byte[zeros + 9];
        result[0] = 0x80;
        ulong bits = 8 * length;
        for (int index = 0; index < 8; index++)
            result[result.Length - 8 + index] = (byte)(bits >> (56 - 8 * index));
        return result;
    }

    public static uint[] Compress(uint[] state, byte[] block)
    {
        if (state.Length != 8 || block.Length != 64)
            throw new ArgumentException("SHA-256 compression needs eight words and one 64-byte block.");
        uint[] words = new uint[64];
        for (int index = 0; index < 16; index++)
        {
            int offset = index * 4;
            words[index] = ((uint)block[offset] << 24) | ((uint)block[offset + 1] << 16)
                | ((uint)block[offset + 2] << 8) | block[offset + 3];
        }
        for (int index = 16; index < 64; index++)
        {
            uint older = words[index - 15], recent = words[index - 2];
            uint small0 = RotateRight(older, 7) ^ RotateRight(older, 18) ^ (older >> 3);
            uint small1 = RotateRight(recent, 17) ^ RotateRight(recent, 19) ^ (recent >> 10);
            words[index] = unchecked(words[index - 16] + small0 + words[index - 7] + small1);
        }
        (uint a, uint b, uint c, uint d, uint e, uint f, uint g, uint h) =
            (state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]);
        for (int index = 0; index < 64; index++)
        {
            uint large1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
            uint choose = (e & f) ^ (~e & g);
            uint first = unchecked(h + large1 + choose + K[index] + words[index]);
            uint large0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
            uint majority = (a & b) ^ (a & c) ^ (b & c);
            uint second = unchecked(large0 + majority);
            (a, b, c, d, e, f, g, h) =
                (unchecked(first + second), a, b, c, unchecked(d + first), e, f, g);
        }
        return [unchecked(state[0] + a), unchecked(state[1] + b),
            unchecked(state[2] + c), unchecked(state[3] + d),
            unchecked(state[4] + e), unchecked(state[5] + f),
            unchecked(state[6] + g), unchecked(state[7] + h)];
    }

    public static byte[] Digest(byte[] message)
    {
        byte[] padding = Padding((ulong)message.Length);
        byte[] padded = new byte[checked(message.Length + padding.Length)];
        message.CopyTo(padded, 0);
        padding.CopyTo(padded, message.Length);
        uint[] state = (uint[])Initial.Clone();
        for (int offset = 0; offset < padded.Length; offset += 64)
            state = Compress(state, padded[offset..(offset + 64)]);
        byte[] digest = new byte[32];
        for (int word = 0; word < 8; word++)
            for (int digit = 0; digit < 4; digit++)
                digest[word * 4 + digit] = (byte)(state[word] >> (24 - digit * 8));
        return digest;
    }

    public static byte[] HmacDigest(byte[] key, byte[] message)
    {
        byte[] normalized = key.Length > 64 ? Digest(key) : key;
        byte[] block = new byte[64];
        normalized.CopyTo(block, 0);
        byte[] inner = new byte[64], outer = new byte[64];
        for (int index = 0; index < 64; index++)
        {
            inner[index] = (byte)(block[index] ^ 0x36);
            outer[index] = (byte)(block[index] ^ 0x5c);
        }
        byte[] innerTag = Digest([.. inner, .. message]);
        return Digest([.. outer, .. innerTag]);
    }
}
