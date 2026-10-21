using Cryptopals.Set1;

namespace Cryptopals.Set2;

/// <summary>A fixed-secret service. Attackers receive only its encryption callback.</summary>
public class SuffixOracle
{
    private readonly byte[] _key;
    private readonly byte[] _secret;
    private readonly byte[] _prefix;

    public SuffixOracle(byte[]? secret = null, byte[]? key = null, byte[]? prefix = null)
    {
        _key = key is null ? new SecureEntropy().Bytes(16) : (byte[])key.Clone();
        if (_key.Length != 16)
            throw new ArgumentException("Use a 16-byte AES key.");
        _secret = secret is null ? Solution2_12.DefaultSecret : (byte[])secret.Clone();
        _prefix = prefix is null ? [] : (byte[])prefix.Clone();
    }

    public byte[] Encrypt(byte[] data) =>
        Solution1_7.Aes128EcbEncrypt(Solution2_9.Pad([.. _prefix, .. data, .. _secret]), _key);

    public byte[] EncryptManual(byte[] data) =>
        Aes128Manual.EncryptEcb(Solution2_9.PadManual([.. _prefix, .. data, .. _secret]), _key);
}

public sealed class ByteAtATimeAttacker(Func<byte[], byte[]> encrypt, bool manual = false)
{
    public byte[] Recover()
    {
        int size = Solution2_12.DiscoverBlockSize(encrypt);
        byte[] probe = encrypt(Enumerable.Repeat((byte)'A', size * 4).ToArray());
        bool ecb = manual ? HasRepeatedBlockManual(probe, size)
            : Solution1_8.RepeatedBlockPairs(probe, size) > 0;
        if (!ecb)
            throw new ArgumentException("No repeated ECB blocks.");
        int initial = encrypt([]).Length;
        int growth = Enumerable.Range(1, size).FirstOrDefault(
            count => encrypt(Enumerable.Repeat((byte)'A', count).ToArray()).Length > initial);
        if (growth == 0)
            throw new ArgumentException("Oracle length changes are inconsistent.");
        byte[] recovered = new byte[initial - growth];
        for (int index = 0; index < recovered.Length; index++)
        {
            byte[] fill = Enumerable.Repeat((byte)'A', size - 1 - index % size).ToArray();
            int start = index / size * size;
            byte[] target = encrypt(fill).AsSpan(start, size).ToArray();
            byte[] known = [.. fill, .. recovered.AsSpan(0, index)];
            byte[] context = known.AsSpan(known.Length - size + 1).ToArray();
            byte[] candidates = new byte[256 * size];
            for (int value = 0; value < 256; value++)
            {
                context.CopyTo(candidates.AsSpan(value * size));
                candidates[(value + 1) * size - 1] = (byte)value;
            }
            byte[] dictionary = encrypt(candidates);
            int? match = null;
            for (int value = 0; value < 256; value++)
                if (dictionary.AsSpan(value * size, size).SequenceEqual(target))
                {
                    if (match is not null)
                        throw new ArgumentException("Candidate blocks are not unique.");
                    match = value;
                }
            recovered[index] = (byte)(match
                ?? throw new ArgumentException("Oracle key or prefix changed."));
        }
        return recovered;
    }

    private static bool HasRepeatedBlockManual(ReadOnlySpan<byte> ciphertext, int size)
    {
        for (int i = 0; i + size <= ciphertext.Length; i += size)
            for (int j = i + size; j + size <= ciphertext.Length; j += size)
                if (ciphertext.Slice(i, size).SequenceEqual(ciphertext.Slice(j, size)))
                    return true;
        return false;
    }
}

public static class Solution2_12
{
    public const string SecretBase64 =
        "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg" +
        "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq" +
        "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg" +
        "YnkK";
    public static byte[] DefaultSecret => Convert.FromBase64String(SecretBase64);
    public static byte[] DefaultSecretManual => Solution1_1.DecodeBase64Manual(SecretBase64);

    public static int DiscoverBlockSize(Func<byte[], byte[]> encrypt, int maxProbe = 256)
    {
        int initial = encrypt([]).Length;
        for (int count = 1; count <= maxProbe; count++)
        {
            int size = encrypt(Enumerable.Repeat((byte)'A', count).ToArray()).Length - initial;
            if (size > 0)
                return size;
        }
        throw new ArgumentException("No stable padded block-size growth found.");
    }

    public static byte[] Solve()
    {
        var service = new SuffixOracle();
        return new ByteAtATimeAttacker(service.Encrypt).Recover();
    }

    public static byte[] SolveManual()
    {
        var service = new SuffixOracle(DefaultSecretManual);
        return new ByteAtATimeAttacker(service.EncryptManual, manual: true).Recover();
    }

    public static bool Challenge12() =>
        DefaultSecret.SequenceEqual(DefaultSecretManual) &&
        Solve().SequenceEqual(DefaultSecret) &&
        SolveManual().SequenceEqual(DefaultSecretManual);
}
