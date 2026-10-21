using Cryptopals.Set2;

namespace Cryptopals.Set4;

public sealed class PlaintextLeakException : ArgumentException
{
    public byte[] Plaintext { get; }
    public PlaintextLeakException(byte[] plaintext) : base("Receiver rejected non-ASCII plaintext.") =>
        Plaintext = (byte[])plaintext.Clone();
}

public sealed class IvEqualsKeyService
{
    private readonly byte[] _key;
    public IvEqualsKeyService(byte[]? key = null, IEntropy? entropy = null)
    {
        _key = key is null ? (entropy ?? new SecureEntropy()).Bytes(16) : (byte[])key.Clone();
        if (_key.Length != 16) throw new ArgumentException("Use a 16-byte AES key.");
    }
    public byte[] Encrypt(byte[] plaintext)
    {
        if (plaintext.Any(value => value >= 128))
            throw new ArgumentException("Sender accepts ASCII bytes only.");
        return Solution2_10.Aes128CbcEncrypt(Solution2_9.Pad(plaintext), _key, _key);
    }
    public byte[] EncryptManual(byte[] plaintext)
    {
        foreach (byte value in plaintext)
            if (value >= 128)
                throw new ArgumentException("Sender accepts ASCII bytes only.");
        return Solution2_10.Aes128CbcEncryptManual(Solution2_9.PadManual(plaintext), _key, _key);
    }
    public bool ValidateManual(byte[] ciphertext)
    {
        byte[] plaintext = Solution2_15.Unpad(Solution2_10.Aes128CbcDecryptManual(ciphertext, _key, _key));
        foreach (byte value in plaintext)
            if (value >= 128)
                throw new PlaintextLeakException(plaintext);
        return true;
    }
    public bool Validate(byte[] ciphertext)
    {
        byte[] plaintext = Solution2_15.Unpad(Solution2_10.Aes128CbcDecrypt(ciphertext, _key, _key));
        if (plaintext.Any(value => value >= 128)) throw new PlaintextLeakException(plaintext);
        return true;
    }
}

public static class Solution4_27
{
    public static byte[] RecoverKey(Func<byte[], byte[]> encrypt, Func<byte[], bool> validate)
    {
        byte[] captured = encrypt(Enumerable.Repeat((byte)'A', 64).ToArray());
        if (captured.Length < 80 || captured.Length % 16 != 0)
            throw new ArgumentException("Need at least five complete CBC blocks.");
        byte[] first = captured[..16];
        foreach (byte[] delta in new[] { new byte[16], Enumerable.Repeat((byte)128, 16).ToArray() })
        {
            byte[] forged = [.. first, .. delta, .. first, .. captured[^32..]];
            try { validate(forged); }
            catch (PlaintextLeakException leak)
            {
                if (leak.Plaintext.Length < 48)
                    throw new ArgumentException("Receiver leaked fewer than three blocks.", leak);
                return Enumerable.Range(0, 16)
                    .Select(i => (byte)(leak.Plaintext[i] ^ leak.Plaintext[32 + i] ^ delta[i])).ToArray();
            }
        }
        throw new ArgumentException("Receiver did not provide the required plaintext error.");
    }
    public static byte[] RecoverKeyManual(Func<byte[], byte[]> encrypt, Func<byte[], bool> validate)
    {
        byte[] chosen = new byte[64];
        Array.Fill(chosen, (byte)'A');
        byte[] captured = encrypt(chosen);
        if (captured.Length < 80 || captured.Length % 16 != 0)
            throw new ArgumentException("Need at least five complete CBC blocks.");
        byte[] first = captured[..16];
        foreach (byte[] delta in new[] { new byte[16], Enumerable.Repeat((byte)128, 16).ToArray() })
        {
            byte[] forged = [.. first, .. delta, .. first, .. captured[^32..]];
            try { validate(forged); }
            catch (PlaintextLeakException leak)
            {
                if (leak.Plaintext.Length < 48)
                    throw new ArgumentException("Receiver leaked fewer than three blocks.", leak);
                byte[] key = new byte[16];
                for (int index = 0; index < 16; index++)
                    key[index] = (byte)(leak.Plaintext[index] ^ leak.Plaintext[32 + index] ^ delta[index]);
                return key;
            }
        }
        throw new ArgumentException("Receiver did not provide the required plaintext error.");
    }
    public static byte[] SolveManual()
    {
        var service = new IvEqualsKeyService(Enumerable.Range(0, 16).Select(i => (byte)i).ToArray());
        return RecoverKeyManual(service.EncryptManual, service.ValidateManual);
    }
    public static byte[] Solve()
    {
        var service = new IvEqualsKeyService(Enumerable.Range(0, 16).Select(i => (byte)i).ToArray());
        return RecoverKey(service.Encrypt, service.Validate);
    }
    public static bool Challenge27() => Solve().SequenceEqual(Enumerable.Range(0, 16).Select(i => (byte)i))
        && SolveManual().SequenceEqual(Solve());
}
