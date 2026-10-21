namespace Cryptopals.Set2;

/// <summary>Reject malformed input before removing the complete padding suffix.</summary>
public static class Solution2_15
{
    public static byte[] Unpad(ReadOnlySpan<byte> data, int blockSize = 16)
    {
        if (blockSize is < 1 or > 255 || data.IsEmpty || data.Length % blockSize != 0)
            throw new ArgumentException("Use a valid size and complete, nonempty blocks.");
        int count = data[^1];
        if (count < 1 || count > blockSize)
            throw new ArgumentException("Invalid PKCS#7 count.");
        foreach (byte value in data[^count..])
            if (value != count)
                throw new ArgumentException("Invalid PKCS#7 suffix.");
        return data[..^count].ToArray();
    }

    public static bool Challenge15()
    {
        if (!Unpad("ICE ICE BABY\x04\x04\x04\x04"u8).SequenceEqual("ICE ICE BABY"u8.ToArray()))
            return false;
        foreach (byte[] invalid in new[]
        {
            "ICE ICE BABY\x05\x05\x05\x05"u8.ToArray(),
            "ICE ICE BABY\x01\x02\x03\x04"u8.ToArray()
        })
        {
            try { Unpad(invalid); }
            catch (ArgumentException) { continue; }
            return false;
        }
        return true;
    }
}
