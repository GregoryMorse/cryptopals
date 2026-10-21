using Cryptopals.Set2;

namespace Cryptopals.Set7;

/// <summary>CBC-MAC over complete blocks. Protocol framing is deliberately separate.</summary>
public static class CbcMac
{
    public const int BlockSize = 16;
    public static readonly byte[] ZeroIv = new byte[BlockSize];

    public static byte[] ComputeManual(ReadOnlySpan<byte> message, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (message.Length == 0 || message.Length % BlockSize != 0)
            throw new ArgumentException("CBC-MAC needs a nonempty sequence of complete blocks.");
        return Solution2_10.Aes128CbcEncryptManual(message, key, iv)[^BlockSize..];
    }

    public static byte[] Compute(ReadOnlySpan<byte> message, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (message.Length == 0 || message.Length % BlockSize != 0)
            throw new ArgumentException("CBC-MAC needs a nonempty sequence of complete blocks.");
        return Solution2_10.Aes128CbcEncrypt(message, key, iv)[^BlockSize..];
    }
}
