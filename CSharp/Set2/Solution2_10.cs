using System.Security.Cryptography;
using System.Text;
using Cryptopals.Set1;

namespace Cryptopals.Set2;

/// <summary>Hand-written CBC chaining over the reviewed raw AES-128 ECB primitive.</summary>
public static class Solution2_10
{
    public const string Key = "YELLOW SUBMARINE";

    private static void Validate(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (key.Length != 16 || iv.Length != 16 || data.Length % 16 != 0)
            throw new ArgumentException("CBC requires a 16-byte key, IV and complete blocks.");
    }

    public static byte[] Aes128CbcEncrypt(
        ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        Validate(plaintext, key, iv);
        byte[] result = new byte[plaintext.Length];
        byte[] previous = iv.ToArray();
        for (int start = 0; start < plaintext.Length; start += 16)
        {
            previous = Solution1_7.Aes128EcbEncrypt(
                Solution1_2.FixedXor(plaintext.Slice(start, 16), previous), key);
            previous.CopyTo(result.AsSpan(start));
        }
        return result;
    }

    public static byte[] Aes128CbcDecrypt(
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        Validate(ciphertext, key, iv);
        byte[] result = Solution1_7.Aes128EcbDecrypt(ciphertext, key);
        for (int start = 0; start < ciphertext.Length; start += 16)
        {
            ReadOnlySpan<byte> previous = start == 0 ? iv : ciphertext.Slice(start - 16, 16);
            for (int index = 0; index < 16; index++)
                result[start + index] ^= previous[index];
        }
        return result;
    }

    public static byte[] Aes128CbcEncryptManual(
        ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        Validate(plaintext, key, iv);
        byte[] result = new byte[plaintext.Length];
        byte[] previous = iv.ToArray();
        for (int start = 0; start < plaintext.Length; start += 16)
        {
            previous = Aes128Manual.EncryptEcb(
                Solution1_2.FixedXor(plaintext.Slice(start, 16), previous), key);
            previous.CopyTo(result.AsSpan(start));
        }
        return result;
    }

    public static byte[] Aes128CbcDecryptManual(
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        Validate(ciphertext, key, iv);
        byte[] result = Aes128Manual.DecryptEcb(ciphertext, key);
        for (int start = 0; start < ciphertext.Length; start += 16)
        {
            ReadOnlySpan<byte> previous = start == 0 ? iv : ciphertext.Slice(start - 16, 16);
            for (int index = 0; index < 16; index++)
                result[start + index] ^= previous[index];
        }
        return result;
    }

    public static byte[] Solve(string? path = null)
    {
        byte[] ciphertext = ChallengeData.ReadBase64Path(path ?? ChallengeData.PathTo("10.txt"));
        return Aes128CbcDecrypt(ciphertext, Encoding.ASCII.GetBytes(Key), new byte[16]);
    }

    public static byte[] SolveManual(string? path = null)
    {
        string encoded = File.ReadAllText(path ?? ChallengeData.PathTo("10.txt"))
            .Replace("\r", "").Replace("\n", "");
        return Aes128CbcDecryptManual(Solution1_1.DecodeBase64Manual(encoded),
            Solution1_5.AsciiBytesManual(Key), new byte[16]);
    }

    public static bool Challenge10()
    {
        byte[] plaintext = Solve();
        byte[] manual = SolveManual();
        byte[] ciphertext = ChallengeData.ReadBase64Path(ChallengeData.PathTo("10.txt"));
        return Convert.ToHexStringLower(SHA256.HashData(plaintext)) == Solution1_7.ExpectedRawSha256
            && Aes128CbcEncrypt(plaintext, Encoding.ASCII.GetBytes(Key), new byte[16])
                .SequenceEqual(ciphertext)
            && manual.SequenceEqual(plaintext)
            && Aes128CbcEncryptManual(manual, Solution1_5.AsciiBytesManual(Key), new byte[16])
                .SequenceEqual(ciphertext);
    }
}
