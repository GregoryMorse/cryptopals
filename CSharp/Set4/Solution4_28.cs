using System.Security.Cryptography;

namespace Cryptopals.Set4;

public sealed class SecretPrefixMacService
{
    private readonly byte[] _key;
    private readonly HashSpec _spec;
    public SecretPrefixMacService(HashSpec? spec = null, byte[]? key = null, IEntropy? entropy = null)
    {
        IEntropy source = entropy ?? new SecureEntropy();
        _key = key is null ? source.Bytes(8 + source.Below(57)) : (byte[])key.Clone();
        _spec = spec ?? Hashes.Sha1;
    }
    public byte[] Sign(byte[] message) => _spec.Digest([.. _key, .. message]);
    public byte[] SignManual(byte[] message)
    {
        if (!ReferenceEquals(_spec, Hashes.Sha1) && !ReferenceEquals(_spec, Hashes.Md4))
            throw new ArgumentException("Manual MAC requires SHA-1 or MD4.");
        byte[] prefixed = new byte[_key.Length + message.Length];
        _key.CopyTo(prefixed, 0);
        message.CopyTo(prefixed, _key.Length);
        return ReferenceEquals(_spec, Hashes.Sha1)
            ? Hashes.Sha1DigestManual(prefixed) : Hashes.Md4DigestManual(prefixed);
    }
    public bool VerifyManual(byte[] message, byte[] signature)
    {
        byte[] expected = SignManual(message);
        if (expected.Length != signature.Length) return false;
        int difference = 0;
        for (int index = 0; index < expected.Length; index++)
            difference |= expected[index] ^ signature[index];
        return difference == 0;
    }
    public bool Verify(byte[] message, byte[] signature) =>
        CryptographicOperations.FixedTimeEquals(Sign(message), signature);
}

public static class Solution4_28
{
    public static readonly byte[] Message =
        "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"u8.ToArray();
    public static readonly byte[] Key = "YELLOW SUBMARINE"u8.ToArray();
    public const string Expected = "08cb9f974e3141954f5b09a648fac55f20427d57";
    public static byte[] Solve() => new SecretPrefixMacService(key: Key).Sign(Message);
    public static bool Challenge28()
    {
        var service = new SecretPrefixMacService(key: Key);
        return Convert.ToHexStringLower(Solve()) == Expected
            && service.SignManual(Message).SequenceEqual(Solve())
            && service.Verify(Message, Solve()) && service.VerifyManual(Message, Solve())
            && !service.Verify([.. Message, (byte)'!'], Solve())
            && !service.VerifyManual([.. Message, (byte)'!'], Solve());
    }
}
