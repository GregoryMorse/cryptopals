using System.Security.Cryptography;
using Cryptopals.Set1;
using Cryptopals.Set3;

namespace Cryptopals.Set4;

public sealed class CtrEditService
{
    private readonly byte[] _key;
    private readonly ulong _nonce;

    public CtrEditService(byte[]? key = null, ulong nonce = 0, IEntropy? entropy = null)
    {
        _key = key is null ? (entropy ?? new SecureEntropy()).Bytes(16) : (byte[])key.Clone();
        _nonce = nonce;
        Solution3_18.Crypt([], _key, _nonce);
    }

    public byte[] Encrypt(byte[] data) => Solution3_18.Crypt(data, _key, _nonce);

    public byte[] EncryptManual(byte[] data) => Solution3_18.CryptManual(data, _key, _nonce);

    public byte[] EditManual(byte[] ciphertext, int offset, byte[] replacement)
    {
        if (offset < 0 || offset > ciphertext.Length || replacement.Length > ciphertext.Length - offset)
            throw new ArgumentException("An edit must stay inside the existing ciphertext.");
        byte[] result = (byte[])ciphertext.Clone();
        byte[] changed = Solution3_18.CryptManual(replacement, _key, _nonce, (UInt128)offset);
        for (int index = 0; index < changed.Length; index++)
            result[offset + index] = changed[index];
        return result;
    }

    public byte[] Edit(byte[] ciphertext, int offset, byte[] replacement)
    {
        if (offset < 0 || offset > ciphertext.Length || replacement.Length > ciphertext.Length - offset)
            throw new ArgumentException("An edit must stay inside the existing ciphertext.");
        byte[] result = (byte[])ciphertext.Clone();
        Solution3_18.Crypt(replacement, _key, _nonce, (UInt128)offset).CopyTo(result, offset);
        return result;
    }
}

public static class Solution4_25
{
    public static byte[] RecoverPlaintext(
        byte[] ciphertext, Func<byte[], int, byte[], byte[]> edit, int? chunkSize = null)
    {
        int size = chunkSize ?? Math.Max(ciphertext.Length, 1);
        if (size <= 0) throw new ArgumentException("Chunk size must be positive.");
        byte[] result = new byte[ciphertext.Length];
        for (int offset = 0; offset < ciphertext.Length;)
        {
            int count = Math.Min(size, ciphertext.Length - offset);
            byte[] edited = edit(ciphertext, offset, new byte[count]);
            if (edited.Length != ciphertext.Length)
                throw new ArgumentException("Edit callback changed the ciphertext length.");
            for (int index = offset; index < offset + count; index++)
                result[index] = (byte)(ciphertext[index] ^ edited[index]);
            offset += count;
        }
        return result;
    }

    public static byte[] OriginalPlaintext() =>
        Solution1_7.Aes128EcbDecrypt(ChallengeData.ReadBase64("25.txt"), "YELLOW SUBMARINE"u8);
    public static byte[] OriginalPlaintextManual()
    {
        string encoded = File.ReadAllText(ChallengeData.PathTo("25.txt"))
            .Replace("\r", "").Replace("\n", "");
        return Aes128Manual.DecryptEcb(Solution1_1.DecodeBase64Manual(encoded),
            Solution1_5.AsciiBytesManual("YELLOW SUBMARINE"));
    }

    public static byte[] SolveManual()
    {
        var service = new CtrEditService(Enumerable.Range(0, 16).Select(i => (byte)i).ToArray());
        byte[] plaintext = OriginalPlaintextManual();
        return RecoverPlaintext(service.EncryptManual(plaintext), service.EditManual);
    }

    public static byte[] Solve()
    {
        var service = new CtrEditService(Enumerable.Range(0, 16).Select(i => (byte)i).ToArray());
        return RecoverPlaintext(service.Encrypt(OriginalPlaintext()), service.Edit);
    }
    public static bool Challenge25()
    {
        byte[] reference = Solve();
        byte[] manual = SolveManual();
        return Convert.ToHexStringLower(SHA256.HashData(reference)) == Solution1_7.ExpectedRawSha256
            && manual.SequenceEqual(reference)
            && OriginalPlaintextManual().SequenceEqual(OriginalPlaintext());
    }
}
