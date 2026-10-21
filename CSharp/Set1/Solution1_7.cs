using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set1;

/// <summary>Raw AES-128 ECB blocks; padding is a separate protocol operation.</summary>
public static class Solution1_7
{
    public const string Key = "YELLOW SUBMARINE";
    public const string ExpectedRawSha256 =
        "368f2b80b437209451355b750181b378f425cc00af3922bcecc8d4a7d84a5198";

    private static void Validate(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key)
    {
        if (key.Length != 16 || data.Length % 16 != 0)
            throw new ArgumentException("Use a 16-byte AES key and complete 16-byte blocks.");
    }

    public static byte[] Aes128EcbDecrypt(
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key)
    {
        Validate(ciphertext, key);
        using Aes aes = Aes.Create();
        aes.Key = key.ToArray();
        return aes.DecryptEcb(ciphertext, PaddingMode.None);
    }

    public static byte[] Aes128EcbEncrypt(
        ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key)
    {
        Validate(plaintext, key);
        using Aes aes = Aes.Create();
        aes.Key = key.ToArray();
        return aes.EncryptEcb(plaintext, PaddingMode.None);
    }

    public static byte[] Solve(string? path = null) =>
        Aes128EcbDecrypt(path is null ? ChallengeData.ReadBase64("7.txt")
            : Convert.FromBase64String(File.ReadAllText(path)), Encoding.ASCII.GetBytes(Key));

    public static byte[] SolveManual(string? path = null)
    {
        string encoded = File.ReadAllText(path ?? ChallengeData.PathTo("7.txt"))
            .Replace("\r", "").Replace("\n", "");
        return Aes128Manual.DecryptEcb(Solution1_1.DecodeBase64Manual(encoded),
            Solution1_5.AsciiBytesManual(Key));
    }

    public static bool Challenge7()
    {
        byte[] reference = Solve();
        byte[] manual = SolveManual();
        return Convert.ToHexStringLower(SHA256.HashData(reference)) == ExpectedRawSha256
            && manual.SequenceEqual(reference)
            && Aes128Manual.EncryptEcb(manual, Solution1_5.AsciiBytesManual(Key))
                .SequenceEqual(ChallengeData.ReadBase64("7.txt"));
    }
}
