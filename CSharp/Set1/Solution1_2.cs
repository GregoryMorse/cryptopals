namespace Cryptopals.Set1;

/// <summary>Pair equal-length raw byte buffers without mutating either input.</summary>
public static class Solution1_2
{
    private const string HexAlphabet = "0123456789abcdef";
    // video:program-input:start
    public const string LeftHex =
        "1c0111001f010100061a024b53535009181c";
    public const string RightHex =
        "686974207468652062756c6c277320657965";
    public const string ExpectedHex =
        "746865206b696420646f6e277420706c6179";
    // video:program-input:end

    // video:primitive:start
    public static byte[] FixedXor(
        ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length != right.Length)
            throw new ArgumentException(
                "Buffers must have equal lengths.");

        byte[] result = new byte[left.Length];
        for (int i = 0; i < result.Length; i++)
            result[i] = (byte)(left[i] ^ right[i]);
        return result;
    }
    // video:primitive:end

    // video:conversion:start
    public static string XorHex(string leftHex, string rightHex) =>
        Convert.ToHexStringLower(FixedXor(
            Convert.FromHexString(leftHex),
            Convert.FromHexString(rightHex)));
    // video:conversion:end

    public static string EncodeHexManual(ReadOnlySpan<byte> data)
    {
        char[] output = new char[checked(data.Length * 2)];
        for (int index = 0; index < data.Length; index++)
        {
            byte value = data[index];
            output[2 * index] = HexAlphabet[value >> 4];
            output[2 * index + 1] = HexAlphabet[value & 15];
        }
        return new string(output);
    }

    public static string XorHexManual(string leftHex, string rightHex) =>
        EncodeHexManual(FixedXor(
            Solution1_1.DecodeHexManual(leftHex),
            Solution1_1.DecodeHexManual(rightHex)));

    // video:challenge:start
    public static bool Challenge2() =>
        XorHex(LeftHex, RightHex) == ExpectedHex &&
        XorHexManual(LeftHex, RightHex) == ExpectedHex;
    // video:challenge:end
}
