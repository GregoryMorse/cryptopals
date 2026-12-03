using System.Buffers.Binary;
using System.Security.Cryptography;
using Cryptopals.Set1;

namespace Cryptopals.Set8;

internal sealed record GcmPacket(byte[] Nonce, byte[] Ciphertext, byte[] Aad, byte[] Tag);

internal static class ManualGcm
{
    private static byte[] AesBlocks(byte[] key, byte[] blocks, bool manual = false)
    {
        if (manual) return Aes128Manual.EncryptEcb(blocks, key);
        using Aes aes = Aes.Create(); aes.Key = key; aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.None;
        using ICryptoTransform encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(blocks, 0, blocks.Length);
    }
    private static byte[] AesBlock(byte[] key, byte[] block, bool manual = false) =>
        AesBlocks(key, block, manual);
    private static byte[] CounterBlock(byte[] nonce)
    {
        if (nonce.Length != 12)
            throw new ArgumentException("Nonce must be 96 bits.");
        byte[] counter = new byte[16];
        for (int index = 0; index < nonce.Length; index++)
            counter[index] = nonce[index];
        counter[15] = 1;
        return counter;
    }
    private static void Increment32(byte[] value)
    {
        for (int index = 15; index >= 12; index--) if (++value[index] != 0) break;
    }
    public static byte[] Ctr(byte[] key, byte[] nonce, byte[] data, bool manual = false)
    {
        byte[] counter = CounterBlock(nonce);
        byte[] output = new byte[data.Length];
        if (manual)
        {
            for (int offset = 0; offset < data.Length; offset += 16)
            {
                Increment32(counter);
                byte[] streamBlock = Aes128Manual.EncryptBlock(counter, key);
                int count = Math.Min(16, data.Length - offset);
                for (int index = 0; index < count; index++)
                    output[offset + index] = (byte)(data[offset + index] ^ streamBlock[index]);
            }
            return output;
        }
        byte[] counters = new byte[((data.Length + 15) / 16) * 16];
        for (int offset = 0; offset < counters.Length; offset += 16)
        {
            Increment32(counter);
            counter.CopyTo(counters, offset);
        }
        byte[] stream = AesBlocks(key, counters);
        for (int index = 0; index < data.Length; index++)
            output[index] = (byte)(data[index] ^ stream[index]);
        return output;
    }
    private static IEnumerable<byte[]> Blocks(byte[] data)
    {
        for (int offset = 0; offset < data.Length; offset += 16)
        {
            byte[] block = new byte[16];
            int count = Math.Min(16, data.Length - offset);
            for (int index = 0; index < count; index++)
                block[index] = data[offset + index];
            yield return block;
        }
    }
    private static IEnumerable<byte[]> BlocksReference(byte[] data)
    {
        for (int offset = 0; offset < data.Length; offset += 16)
        {
            byte[] block = new byte[16];
            Array.Copy(data, offset, block, 0, Math.Min(16, data.Length - offset));
            yield return block;
        }
    }
    internal static byte[] LengthBlockManual(long aadBytes, long ciphertextBytes)
    {
        if (aadBytes < 0 || ciphertextBytes < 0 ||
            aadBytes >= (1L << 61) || ciphertextBytes >= (1L << 61))
            throw new ArgumentOutOfRangeException(nameof(aadBytes),
                "GCM bit lengths must fit in 64 bits.");
        ulong aadBits = (ulong)aadBytes * 8;
        ulong ciphertextBits = (ulong)ciphertextBytes * 8;
        byte[] length = new byte[16];
        for (int index = 0; index < 8; index++)
        {
            length[7 - index] = (byte)(aadBits >> (8 * index));
            length[15 - index] = (byte)(ciphertextBits >> (8 * index));
        }
        return length;
    }
    internal static byte[] LengthBlock(long aadBytes, long ciphertextBytes)
    {
        byte[] length = new byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(length.AsSpan(0, 8), checked((ulong)aadBytes * 8));
        BinaryPrimitives.WriteUInt64BigEndian(length.AsSpan(8, 8), checked((ulong)ciphertextBytes * 8));
        return length;
    }
    public static UInt128 GHash(UInt128 h, byte[] aad, byte[] ciphertext,
        bool manualControls = true)
    {
        UInt128 state = 0;
        if (manualControls)
        {
            foreach (byte[] block in Blocks(aad))
                state = Gf128.Multiply(state ^ Gf128.FromBlock(block), h);
            foreach (byte[] block in Blocks(ciphertext))
                state = Gf128.Multiply(state ^ Gf128.FromBlock(block), h);
            byte[] length = LengthBlockManual(aad.LongLength, ciphertext.LongLength);
            return Gf128.Multiply(state ^ Gf128.FromBlock(length), h);
        }
        byte[] referenceLength = LengthBlock(aad.LongLength, ciphertext.LongLength);
        foreach (byte[] block in BlocksReference(aad)
            .Concat(BlocksReference(ciphertext)).Append(referenceLength))
            state = Gf128.Multiply(state ^ Gf128.FromBlock(block), h);
        return state;
    }
    public static UInt128 AuthenticationKey(byte[] key, bool manual = false) =>
        Gf128.FromBlock(AesBlock(key, new byte[16], manual));
    public static GcmPacket Encrypt(byte[] key, byte[] nonce, byte[] plaintext,
        byte[]? aad = null, int tagBits = 128, bool manual = false)
    {
        aad ??= [];
        if (tagBits is not (32 or 64 or 96 or 104 or 112 or 120 or 128)) throw new ArgumentException("Invalid GCM tag size.");
        byte[] ciphertext = Ctr(key, nonce, plaintext, manual);
        UInt128 tag = Gf128.FromBlock(AesBlock(key, CounterBlock(nonce), manual)) ^
            GHash(AuthenticationKey(key, manual), aad, ciphertext);
        return new(nonce, ciphertext, aad, Gf128.ToBlock(tag)[..(tagBits / 8)]);
    }
    private static bool EqualTagManual(byte[] left, byte[] right)
    {
        if (left.Length != right.Length) return false;
        int difference = 0;
        for (int index = 0; index < left.Length; index++)
            difference |= left[index] ^ right[index];
        return difference == 0;
    }
    public static bool Authenticate(byte[] key, GcmPacket packet, bool manual = false)
    {
        GcmPacket expected = Encrypt(key, packet.Nonce,
            Ctr(key, packet.Nonce, packet.Ciphertext, manual),
            packet.Aad, packet.Tag.Length * 8, manual);
        return (manual
                ? EqualTagManual(expected.Ciphertext, packet.Ciphertext)
                : expected.Ciphertext.SequenceEqual(packet.Ciphertext)) &&
            (manual ? EqualTagManual(expected.Tag, packet.Tag) :
                CryptographicOperations.FixedTimeEquals(expected.Tag, packet.Tag));
    }
}
