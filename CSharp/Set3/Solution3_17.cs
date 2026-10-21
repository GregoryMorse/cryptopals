using Cryptopals.Set2;

namespace Cryptopals.Set3;

public sealed record SealedMessage(byte[] IV, byte[] Ciphertext);

public sealed class PaddingOracleService
{
    private readonly byte[] _key;
    private readonly byte[][] _messages;
    private readonly IEntropy _entropy;

    public PaddingOracleService(
        byte[][]? messages = null, byte[]? key = null, IEntropy? entropy = null)
    {
        _entropy = entropy ?? new SecureEntropy();
        _key = key is null ? _entropy.Bytes(16) : (byte[])key.Clone();
        _messages = (messages ?? Solution3_17.Messages).Select(row => (byte[])row.Clone()).ToArray();
        if (_key.Length != 16 || _messages.Length == 0)
            throw new ArgumentException("Supply a 16-byte key and at least one message.");
    }

    public SealedMessage Issue()
    {
        byte[] message = _messages[_entropy.Below(_messages.Length)];
        byte[] iv = _entropy.Bytes(16);
        return new(iv, Solution2_10.Aes128CbcEncrypt(Solution2_9.Pad(message), _key, iv));
    }

    public SealedMessage IssueManual()
    {
        byte[] message = _messages[_entropy.Below(_messages.Length)];
        byte[] iv = _entropy.Bytes(16);
        return new(iv, Solution2_10.Aes128CbcEncryptManual(
            Solution2_9.PadManual(message), _key, iv));
    }

    public bool Valid(byte[] ciphertext, byte[] iv)
    {
        try
        {
            Solution2_15.Unpad(Solution2_10.Aes128CbcDecrypt(ciphertext, _key, iv));
            return true;
        }
        catch (ArgumentException) { return false; }
    }

    public bool ValidManual(byte[] ciphertext, byte[] iv)
    {
        try
        {
            Solution2_15.Unpad(Solution2_10.Aes128CbcDecryptManual(ciphertext, _key, iv));
            return true;
        }
        catch (ArgumentException) { return false; }
    }
}

public sealed class PaddingOracleAttacker(Func<byte[], byte[], bool> valid)
{
    public byte[] Recover(SealedMessage message)
    {
        if (message.IV.Length != 16 || message.Ciphertext.Length == 0
            || message.Ciphertext.Length % 16 != 0)
            throw new ArgumentException("Supply an IV and a nonempty complete CBC ciphertext.");
        byte[] recovered = new byte[message.Ciphertext.Length];
        byte[] previous = message.IV;
        for (int start = 0; start < message.Ciphertext.Length; start += 16)
        {
            byte[] target = message.Ciphertext.AsSpan(start, 16).ToArray();
            byte[] intermediate = new byte[16];
            for (int position = 15; position >= 0; position--)
            {
                byte padding = (byte)(16 - position);
                byte[] probe = new byte[16];
                for (int index = position + 1; index < 16; index++)
                    probe[index] = (byte)(intermediate[index] ^ padding);
                var matches = new List<byte>();
                for (int value = 0; value < 256; value++)
                {
                    probe[position] = (byte)value;
                    if (!valid(target, probe))
                        continue;
                    if (padding == 1)
                    {
                        // True 01 survives this change; a longer pad does not.
                        probe[14] ^= 1;
                        bool confirmed = valid(target, probe);
                        probe[14] ^= 1;
                        if (!confirmed)
                            continue;
                    }
                    matches.Add((byte)(value ^ padding));
                }
                if (matches.Count != 1)
                    throw new ArgumentException("Expected one confirmed byte from a stable oracle.");
                intermediate[position] = matches[0];
            }
            for (int index = 0; index < 16; index++)
                recovered[start + index] = (byte)(intermediate[index] ^ previous[index]);
            previous = target;
        }
        return Solution2_15.Unpad(recovered);
    }
}

public static class Solution3_17
{
    public static readonly string[] MessageBase64 =
    [
        "MDAwMDAwTm93IHRoYXQgdGhlIHBhcnR5IGlzIGp1bXBpbmc=",
        "MDAwMDAxV2l0aCB0aGUgYmFzcyBraWNrZWQgaW4gYW5kIHRoZSBWZWdhJ3MgYXJlIHB1bXBpbic=",
        "MDAwMDAyUXVpY2sgdG8gdGhlIHBvaW50LCB0byB0aGUgcG9pbnQsIG5vIGZha2luZw==",
        "MDAwMDAzQ29va2luZyBNQydzIGxpa2UgYSBwb3VuZCBvZiBiYWNvbg==",
        "MDAwMDA0QnVybmluZyAnZW0sIGlmIHlvdSBhaW4ndCBxdWljayBhbmQgbmltYmxl",
        "MDAwMDA1SSBnbyBjcmF6eSB3aGVuIEkgaGVhciBhIGN5bWJhbA==",
        "MDAwMDA2QW5kIGEgaGlnaCBoYXQgd2l0aCBhIHNvdXBlZCB1cCB0ZW1wbw==",
        "MDAwMDA3SSdtIG9uIGEgcm9sbCwgaXQncyB0aW1lIHRvIGdvIHNvbG8=",
        "MDAwMDA4b2xsaW4nIGluIG15IGZpdmUgcG9pbnQgb2g=",
        "MDAwMDA5aXRoIG15IHJhZy10b3AgZG93biBzbyBteSBoYWlyIGNhbiBibG93"
    ];
    public static byte[][] Messages =>
        MessageBase64.Select(Convert.FromBase64String).ToArray();
    public static byte[][] MessagesManual =>
        MessageBase64.Select(Cryptopals.Set1.Solution1_1.DecodeBase64Manual).ToArray();

    public static byte[] Solve()
    {
        var service = new PaddingOracleService(entropy: new FixtureEntropy("Padding oracle"u8.ToArray()));
        return new PaddingOracleAttacker(service.Valid).Recover(service.Issue());
    }

    public static byte[] SolveManual()
    {
        var service = new PaddingOracleService(MessagesManual,
            entropy: new FixtureEntropy("Padding oracle"u8.ToArray()));
        return new PaddingOracleAttacker(service.ValidManual)
            .Recover(service.IssueManual());
    }

    public static bool Challenge17()
    {
        byte[] recovered = Solve();
        byte[] manual = SolveManual();
        return Messages.Zip(MessagesManual).All(pair => pair.First.SequenceEqual(pair.Second))
            && Messages.Any(message => message.SequenceEqual(recovered))
            && MessagesManual.Any(message => message.SequenceEqual(manual));
    }
}
