using System.Text;

namespace Cryptopals.Set1;

public static class Solution1_5
{
    public const string Plaintext =
        "Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal";
    public const string Key = "ICE";
    public const string ExpectedHex =
        "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272" +
        "a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f";

    public static byte[] RepeatingKeyXor(
        ReadOnlySpan<byte> data, ReadOnlySpan<byte> key, long offset = 0)
    {
        if (key.IsEmpty || offset < 0)
            throw new ArgumentException("Use a nonempty key and nonnegative offset.");
        byte[] result = new byte[data.Length];
        // Reduce first, so even long.MaxValue offsets cannot overflow.
        int position = (int)(offset % key.Length);
        for (int i = 0; i < result.Length; i++)
        {
            result[i] = (byte)(data[i] ^ key[position]);
            if (++position == key.Length)
                position = 0;
        }
        return result;
    }

    public static byte[] AsciiBytesManual(string text)
    {
        byte[] result = new byte[text.Length];
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] > 0x7f)
                throw new ArgumentException("Expected ASCII text.", nameof(text));
            result[i] = (byte)text[i];
        }
        return result;
    }

    public static bool Challenge5()
    {
        byte[] reference = RepeatingKeyXor(
            Encoding.ASCII.GetBytes(Plaintext), Encoding.ASCII.GetBytes(Key));
        byte[] manual = RepeatingKeyXor(
            AsciiBytesManual(Plaintext), AsciiBytesManual(Key));
        return Convert.ToHexStringLower(reference) == ExpectedHex
            && Solution1_2.EncodeHexManual(manual) == ExpectedHex
            && manual.SequenceEqual(reference);
    }
}
