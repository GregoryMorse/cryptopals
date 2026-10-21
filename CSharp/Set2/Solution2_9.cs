namespace Cryptopals.Set2;

/// <summary>Append a nonempty PKCS#7 count suffix, including on block boundaries.</summary>
public static class Solution2_9
{
    public static byte[] Pad(ReadOnlySpan<byte> data, int blockSize = 16)
    {
        if (blockSize is < 1 or > 255)
            throw new ArgumentException("PKCS#7 block size must be in 1..255.");
        int count = blockSize - data.Length % blockSize;
        byte[] result = new byte[checked(data.Length + count)];
        data.CopyTo(result);
        result.AsSpan(data.Length).Fill((byte)count);
        return result;
    }

    public static byte[] PadManual(ReadOnlySpan<byte> data, int blockSize = 16)
    {
        if (blockSize is < 1 or > 255)
            throw new ArgumentException("PKCS#7 block size must be in 1..255.");
        int count = blockSize - data.Length % blockSize;
        byte[] result = new byte[checked(data.Length + count)];
        for (int index = 0; index < data.Length; index++)
            result[index] = data[index];
        for (int index = data.Length; index < result.Length; index++)
            result[index] = (byte)count;
        return result;
    }

    public static bool Challenge9() =>
        Pad("YELLOW SUBMARINE"u8, 20).SequenceEqual(
            "YELLOW SUBMARINE\x04\x04\x04\x04"u8.ToArray())
        && PadManual("YELLOW SUBMARINE"u8, 20).SequenceEqual(
            "YELLOW SUBMARINE\x04\x04\x04\x04"u8.ToArray());
}
