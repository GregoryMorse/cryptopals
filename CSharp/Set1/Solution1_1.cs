using System;
using System.Text;

namespace Cryptopals.Set1;

/// <summary>Convert compact hexadecimal to RFC 4648 Base64 via raw bytes.</summary>
public static class Solution1_1
{
    // video:program-input:start
    public const string InputHex =
        "49276d206b696c6c696e6720796f757220627261696e206c696b65" +
        "206120706f69736f6e6f7573206d757368726f6f6d";
    public const string ExpectedBase64 =
        "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtl" +
        "IGEgcG9pc29ub3VzIG11c2hyb29t";
    // video:program-input:end
    private const string Alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    // video:library:start
    public static string HexToBase64(
        string hex) =>
        Convert.ToBase64String(
            Convert.FromHexString(hex));
    // video:library:end

    // video:challenge:start
    public static bool Challenge1() =>
        HexToBase64(InputHex) == ExpectedBase64 &&
        HexToBase64Manual(InputHex) == ExpectedBase64;
    // video:challenge:end

    // video:manual:start
    public static string EncodeBase64(ReadOnlySpan<byte> data)
    {
        var result = new StringBuilder();
        for (int offset = 0; offset < data.Length; offset += 3)
        {
            int count = Math.Min(3, data.Length - offset);
            int word = data[offset] << 16;
            if (count > 1) word |= data[offset + 1] << 8;
            if (count > 2) word |= data[offset + 2];

            result.Append(Alphabet[(word >> 18) & 63]);
            result.Append(Alphabet[(word >> 12) & 63]);
            result.Append(count > 1 ? Alphabet[(word >> 6) & 63] : '=');
            result.Append(count > 2 ? Alphabet[word & 63] : '=');
        }
        return result.ToString();
    }
    // video:manual:end

    private static int HexNibble(char value)
    {
        if (value is >= '0' and <= '9') return value - '0';
        if (value is >= 'a' and <= 'f') return value - 'a' + 10;
        if (value is >= 'A' and <= 'F') return value - 'A' + 10;
        throw new FormatException("Expected a hexadecimal digit.");
    }

    public static byte[] DecodeHexManual(string hex)
    {
        ArgumentNullException.ThrowIfNull(hex);
        if ((hex.Length & 1) != 0)
            throw new FormatException("Expected an even number of hexadecimal digits.");
        byte[] result = new byte[hex.Length / 2];
        for (int index = 0; index < result.Length; index++)
            result[index] = (byte)((HexNibble(hex[2 * index]) << 4) |
                HexNibble(hex[2 * index + 1]));
        return result;
    }

    public static string HexToBase64Manual(string hex) =>
        EncodeBase64(DecodeHexManual(hex));

    private static int Base64Digit(char value)
    {
        if (value is >= 'A' and <= 'Z') return value - 'A';
        if (value is >= 'a' and <= 'z') return value - 'a' + 26;
        if (value is >= '0' and <= '9') return value - '0' + 52;
        if (value == '+') return 62;
        if (value == '/') return 63;
        throw new FormatException("Expected a Base64 alphabet character.");
    }

    public static byte[] DecodeBase64Manual(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if ((text.Length & 3) != 0)
            throw new FormatException("Base64 requires complete four-character groups.");
        byte[] result = new byte[text.Length / 4 * 3];
        int count = 0;
        for (int offset = 0; offset < text.Length; offset += 4)
        {
            int first = Base64Digit(text[offset]);
            int second = Base64Digit(text[offset + 1]);
            result[count++] = (byte)((first << 2) | (second >> 4));
            if (text[offset + 2] == '=')
            {
                if (text[offset + 3] != '=' || offset + 4 != text.Length || (second & 15) != 0)
                    throw new FormatException("Invalid Base64 padding or unused bits.");
            }
            else
            {
                int third = Base64Digit(text[offset + 2]);
                result[count++] = (byte)((second << 4) | (third >> 2));
                if (text[offset + 3] == '=')
                {
                    if (offset + 4 != text.Length || (third & 3) != 0)
                        throw new FormatException("Invalid Base64 padding or unused bits.");
                }
                else
                {
                    int fourth = Base64Digit(text[offset + 3]);
                    result[count++] = (byte)((third << 6) | fourth);
                }
            }
        }
        Array.Resize(ref result, count);
        return result;
    }
}
