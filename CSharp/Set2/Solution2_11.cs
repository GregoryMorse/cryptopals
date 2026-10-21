using Cryptopals.Set1;

namespace Cryptopals.Set2;

public enum CipherMode { ECB, CBC }

/// <summary>Fresh key, affixes, IV and hidden mode for every encryption request.</summary>
public sealed class EncryptionOracle(IEntropy? entropy = null)
{
    private readonly IEntropy _entropy = entropy ?? new SecureEntropy();

    public byte[] Encrypt(byte[] data)
    {
        byte[] key = _entropy.Bytes(16);
        byte[] prefix = _entropy.Bytes(5 + _entropy.Below(6));
        byte[] suffix = _entropy.Bytes(5 + _entropy.Below(6));
        byte[] plaintext = Solution2_9.Pad([.. prefix, .. data, .. suffix]);
        return _entropy.Below(2) == 0
            ? Solution1_7.Aes128EcbEncrypt(plaintext, key)
            : Solution2_10.Aes128CbcEncrypt(plaintext, key, _entropy.Bytes(16));
    }

    public byte[] EncryptManual(byte[] data)
    {
        byte[] key = _entropy.Bytes(16);
        byte[] prefix = _entropy.Bytes(5 + _entropy.Below(6));
        byte[] suffix = _entropy.Bytes(5 + _entropy.Below(6));
        byte[] plaintext = Solution2_9.PadManual([.. prefix, .. data, .. suffix]);
        return _entropy.Below(2) == 0
            ? Aes128Manual.EncryptEcb(plaintext, key)
            : Solution2_10.Aes128CbcEncryptManual(plaintext, key, _entropy.Bytes(16));
    }
}

public static class Solution2_11
{
    public static readonly byte[] Probe = [.. Enumerable.Repeat((byte)'A', 64),
        .. Enumerable.Repeat((byte)'B', 64)];

    public static CipherMode ClassifyMode(ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.Length < 8 * 16 || ciphertext.Length % 16 != 0)
            throw new ArgumentException("Expected complete ciphertext with both probe regions.");
        ReadOnlySpan<byte> first = ciphertext.Slice(16, 3 * 16);
        ReadOnlySpan<byte> second = ciphertext.Slice(5 * 16, 3 * 16);
        return Solution1_8.RepeatedBlockPairs(first) == 3
            && Solution1_8.RepeatedBlockPairs(second) == 3
            && !ciphertext.Slice(4 * 16, 16).SequenceEqual(ciphertext.Slice(5 * 16, 16))
            ? CipherMode.ECB : CipherMode.CBC;
    }

    public static CipherMode ClassifyModeManual(ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.Length < 8 * 16 || ciphertext.Length % 16 != 0)
            throw new ArgumentException("Expected complete ciphertext with both probe regions.");
        ReadOnlySpan<byte> a = ciphertext.Slice(16, 16);
        ReadOnlySpan<byte> b = ciphertext.Slice(5 * 16, 16);
        return a.SequenceEqual(ciphertext.Slice(32, 16))
            && a.SequenceEqual(ciphertext.Slice(48, 16))
            && b.SequenceEqual(ciphertext.Slice(6 * 16, 16))
            && b.SequenceEqual(ciphertext.Slice(7 * 16, 16))
            && !ciphertext.Slice(4 * 16, 16).SequenceEqual(b)
            ? CipherMode.ECB : CipherMode.CBC;
    }

    public static CipherMode DetectMode(Func<byte[], byte[]> encrypt) =>
        ClassifyMode(encrypt(Probe));

    public static CipherMode DetectModeManual(Func<byte[], byte[]> encrypt) =>
        ClassifyModeManual(encrypt(Probe));

    public static bool Challenge11()
    {
        foreach (CipherMode expected in Enum.GetValues<CipherMode>())
        {
            var oracle = new EncryptionOracle(new FixtureEntropy(mode: (int)expected));
            var manual = new EncryptionOracle(new FixtureEntropy(mode: (int)expected));
            if (DetectMode(oracle.Encrypt) != expected
                || DetectModeManual(manual.EncryptManual) != expected)
                return false;
        }
        return true;
    }
}
