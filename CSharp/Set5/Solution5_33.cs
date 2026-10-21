using System.Numerics;
using Cryptopals.Set2;
using Cryptopals.Set4;

namespace Cryptopals.Set5;

public sealed record DhGroup
{
    public BigInteger Modulus { get; }
    public BigInteger Generator { get; }
    public DhGroup(BigInteger modulus, BigInteger generator)
    {
        if (modulus <= 2 || generator < 0 || generator > modulus)
            throw new ArgumentException("Use a modulus above two and a generator in 0..p.");
        Modulus = modulus;
        Generator = generator;
    }
    public void Validate()
    {
        if (Generator <= 1 || Generator >= Modulus - 1)
            throw new ArgumentException("Rejected degenerate negotiated generator.");
    }
}

public sealed record Packet(byte[] IV, byte[] Ciphertext);

public sealed class DhParticipant
{
    private readonly BigInteger _private;
    private readonly IEntropy _entropy;
    private readonly bool _hardened;
    private readonly bool _manual;
    private byte[]? _key;
    public DhGroup Group { get; }
    public BigInteger Public { get; }

    public DhParticipant(DhGroup? group = null, BigInteger? privateExponent = null, IEntropy? entropy = null, bool hardened = false, bool manual = false)
    {
        Group = group ?? Solution5_33.DefaultGroup;
        _entropy = entropy ?? new SecureEntropy();
        _hardened = hardened;
        _manual = manual;
        if (hardened) Group.Validate();
        _private = privateExponent ?? 1 + (manual
            ? Arithmetic.RandomBelowManual(Group.Modulus - 1, _entropy)
            : Arithmetic.RandomBelow(Group.Modulus - 1, _entropy));
        if (_private < 1 || _private >= Group.Modulus)
            throw new ArgumentException("Protocol exponents must be in 1..p-1.");
        Public = Arithmetic.ModExp(Group.Generator, _private, Group.Modulus);
    }

    public void AcceptPeer(BigInteger value)
    {
        if (_key is not null) throw new ArgumentException("This participant already completed its handshake.");
        if (value < 0 || (_hardened && (value <= 1 || value >= Group.Modulus - 1)))
            throw new ArgumentException("Rejected peer public value.");
        BigInteger secret = Arithmetic.ModExp(value, _private, Group.Modulus);
        _key = _manual ? Solution5_33.SessionKeyManual(secret) : Solution5_33.SessionKey(secret);
    }

    public Packet Seal(byte[] message)
    {
        byte[] key = _key ?? throw new ArgumentException("Complete the handshake before sending.");
        return _manual ? Solution5_33.SealPacketManual(message, key, _entropy)
            : Solution5_33.SealPacket(message, key, _entropy);
    }
    public byte[] Open(Packet packet)
    {
        byte[] key = _key ?? throw new ArgumentException("Complete the handshake before receiving.");
        return _manual ? Solution5_33.OpenPacketManual(packet, key)
            : Solution5_33.OpenPacket(packet, key);
    }
}

public static class Solution5_33
{
    public static readonly BigInteger P = Arithmetic.DecodeInteger(Convert.FromHexString(
        "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024" +
        "e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd" +
        "3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec" +
        "6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f" +
        "24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361" +
        "c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552" +
        "bb9ed529077096966d670c354e4abc9804f1746c08ca237327" +
        "ffffffffffffffff"));
    public static readonly BigInteger LargeA = Arithmetic.DecodeInteger(Convert.FromHexString("123456789abcdef123456789abcdef"));
    public static readonly BigInteger LargeB = Arithmetic.DecodeInteger(Convert.FromHexString("0fedcba9876543210fedcba987654321"));
    public static readonly DhGroup DefaultGroup = new(P, 2);
    private static byte[] Frame => "Cryptopals echo\0"u8.ToArray();

    public static byte[] SessionKey(BigInteger secret) => Hashes.Sha1.Digest(Arithmetic.EncodeInteger(secret))[..16];

    public static byte[] SessionKeyManual(BigInteger secret) =>
        Hashes.Sha1DigestManual(Arithmetic.EncodeIntegerManual(secret))[..16];

    public static Packet SealPacketManual(byte[] message, byte[] key, IEntropy entropy)
    {
        byte[] iv = entropy.Bytes(16);
        byte[] plaintext = Solution2_9.PadManual([.. Frame, .. message]);
        return new(iv, Solution2_10.Aes128CbcEncryptManual(plaintext, key, iv));
    }

    public static byte[] OpenPacketManual(Packet packet, byte[] key)
    {
        byte[] raw = Solution2_10.Aes128CbcDecryptManual(packet.Ciphertext, key, packet.IV);
        byte[] plaintext = Solution2_15.Unpad(raw);
        if (!plaintext.AsSpan().StartsWith(Frame))
            throw new ArgumentException("Invalid public echo-protocol frame.");
        return plaintext[Frame.Length..];
    }

    public static Packet SealPacket(byte[] message, byte[] key, IEntropy entropy)
    {
        byte[] iv = entropy.Bytes(16);
        return new(iv, Solution2_10.Aes128CbcEncrypt(Solution2_9.Pad([.. Frame, .. message]), key, iv));
    }

    public static byte[] OpenPacket(Packet packet, byte[] key)
    {
        byte[] plaintext = Solution2_15.Unpad(Solution2_10.Aes128CbcDecrypt(packet.Ciphertext, key, packet.IV));
        if (!plaintext.AsSpan().StartsWith(Frame))
            throw new ArgumentException("Invalid public echo-protocol frame.");
        return plaintext[Frame.Length..];
    }

    public static (BigInteger Alice, BigInteger Bob, BigInteger Secret) SharedSecret(DhGroup group, BigInteger a, BigInteger b)
    {
        if (a < 0 || b < 0) throw new ArgumentException("Exponents must be nonnegative.");
        BigInteger alice = Arithmetic.ModExp(group.Generator, a, group.Modulus);
        BigInteger bob = Arithmetic.ModExp(group.Generator, b, group.Modulus);
        BigInteger secret = Arithmetic.ModExp(bob, a, group.Modulus);
        if (secret != Arithmetic.ModExp(alice, b, group.Modulus))
            throw new ArgumentException("Diffie-Hellman agreement failed.");
        return (alice, bob, secret);
    }
    public static (BigInteger Small, BigInteger Large) Solve() =>
        (SharedSecret(new(37, 5), 17, 29).Secret, SharedSecret(DefaultGroup, LargeA, LargeB).Secret);
    public static bool Challenge33()
    {
        var result = Solve();
        return result.Small == BigInteger.ModPow(5, 17 * 29, 37)
            && result.Large == BigInteger.ModPow(2, LargeA * LargeB, P)
            && SessionKeyManual(result.Large).SequenceEqual(SessionKey(result.Large));
    }
}
