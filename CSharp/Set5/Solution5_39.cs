using System.Collections.Concurrent;
using System.Numerics;
using System.Text.Json;

namespace Cryptopals.Set5;

public sealed record RsaCiphertext(int Length, BigInteger Value);

public sealed record RsaPublicKey
{
    public BigInteger Modulus { get; }
    public BigInteger Exponent { get; }
    public RsaPublicKey(BigInteger modulus, BigInteger? exponent = null)
    {
        BigInteger e = exponent ?? 3;
        if (modulus <= 1 || e < 3 || e.IsEven) throw new ArgumentException("Invalid RSA public key.");
        Modulus = modulus;
        Exponent = e;
    }
    public BigInteger EncryptInt(BigInteger message)
    {
        if (message < 0 || message >= Modulus) throw new ArgumentException("Plaintext integer must be in 0..n-1.");
        return Arithmetic.ModExp(message, Exponent, Modulus);
    }
    public RsaCiphertext EncryptBytesManual(byte[] message)
    {
        if (message.Length > (Modulus.GetBitLength() + 7) / 8)
            throw new ArgumentException("Message is longer than the modulus byte width.");
        return new(message.Length, EncryptInt(Arithmetic.DecodeIntegerManual(message)));
    }
    public RsaCiphertext EncryptBytes(byte[] message)
    {
        if (message.Length > (Modulus.GetBitLength() + 7) / 8)
            throw new ArgumentException("Message is longer than the modulus byte width.");
        return new(message.Length, EncryptInt(Arithmetic.DecodeInteger(message)));
    }
}

public sealed class RsaPrivateKey
{
    private readonly BigInteger _private;
    public RsaPublicKey Public { get; }
    public RsaPrivateKey(BigInteger modulus, BigInteger exponent, BigInteger privateExponent)
    {
        if (modulus <= 1 || privateExponent <= 0) throw new ArgumentException("Invalid RSA private parameters.");
        Public = new(modulus, exponent);
        _private = privateExponent;
    }
    public static RsaPrivateKey FromPrimes(BigInteger p, BigInteger q, int exponent = 3,
        IEntropy? entropy = null, bool manual = false, bool proveWithPariGp = false,
        string gpExecutable = "gp")
    {
        IEntropy source = entropy ?? new SecureEntropy();
        bool PrimeCheck(BigInteger value) => proveWithPariGp
            ? PariGpPrimality.IsPrimeProven(value, gpExecutable)
            : Arithmetic.IsProbablePrime(value, entropy: source, manual: manual);
        if (p == q || !PrimeCheck(p) || !PrimeCheck(q))
            throw new ArgumentException("RSA requires distinct accepted prime factors.");
        BigInteger totient = (p - 1) * (q - 1);
        BigInteger divisor = manual ? Arithmetic.ExtendedGcd(exponent, totient).Gcd
            : BigInteger.GreatestCommonDivisor(exponent, totient);
        if (exponent < 3 || exponent % 2 == 0 || divisor != 1)
            throw new ArgumentException("Public exponent must be odd and coprime to the totient.");
        return new(p * q, exponent, Arithmetic.InvMod(exponent, totient));
    }
    public static RsaPrivateKey Generate(int bits = 2048, int exponent = 3,
        IEntropy? entropy = null, bool manual = false)
    {
        if (bits < 64 || exponent < 3 || exponent % 2 == 0)
            throw new ArgumentException("Use at least 64 modulus bits and an odd exponent.");
        IEntropy source = entropy ?? new SecureEntropy();
        for (int attempt = 0; attempt < Reliability.OperationRetryLimit; attempt++)
        {
            BigInteger p = Arithmetic.GeneratePrime(bits / 2, exponent, source, manual: manual);
            BigInteger q = Arithmetic.GeneratePrime(bits - bits / 2, exponent, source, manual: manual);
            if (p != q && (p * q).GetBitLength() == bits)
                return FromPrimes(p, q, exponent, source, manual);
        }
        throw new InvalidOperationException("RSA generation exceeded its key-pair retry budget.");
    }
    public BigInteger DecryptInt(BigInteger ciphertext)
    {
        if (ciphertext < 0 || ciphertext >= Public.Modulus)
            throw new ArgumentException("Ciphertext integer must be in 0..n-1.");
        return Arithmetic.ModExp(ciphertext, _private, Public.Modulus);
    }
    public byte[] DecryptBytesManual(RsaCiphertext ciphertext)
    {
        if (ciphertext.Length < 0 || ciphertext.Length > (Public.Modulus.GetBitLength() + 7) / 8)
            throw new ArgumentException("Invalid recorded byte length.");
        BigInteger plaintext = DecryptInt(ciphertext.Value);
        if (plaintext >= (BigInteger.One << checked(8 * ciphertext.Length)))
            throw new ArgumentException("Plaintext does not fit the recorded byte length.");
        byte[] result = new byte[ciphertext.Length];
        for (int index = result.Length - 1; index >= 0; index--)
        {
            result[index] = (byte)(plaintext & 255);
            plaintext >>= 8;
        }
        return result;
    }
    public byte[] DecryptBytes(RsaCiphertext ciphertext)
    {
        if (ciphertext.Length < 0 || ciphertext.Length > (Public.Modulus.GetBitLength() + 7) / 8)
            throw new ArgumentException("Invalid recorded byte length.");
        BigInteger plaintext = DecryptInt(ciphertext.Value);
        if (plaintext >= (BigInteger.One << checked(8 * ciphertext.Length)))
            throw new ArgumentException("Plaintext does not fit the recorded byte length.");
        byte[] result = new byte[ciphertext.Length];
        if (ciphertext.Length > 0)
        {
            byte[] minimal = Arithmetic.EncodeInteger(plaintext);
            minimal.CopyTo(result, result.Length - minimal.Length);
        }
        return result;
    }
}

public static class Solution5_39
{
    private static readonly ConcurrentDictionary<int, RsaPrivateKey> Fixtures = new();
    private static readonly ConcurrentDictionary<int, RsaPrivateKey> ManualFixtures = new();
    public static byte[] Message => "Cryptopals: textbook RSA"u8.ToArray();
    public static RsaPrivateKey FixtureKey(int index = 0) => Fixtures.GetOrAdd(index, number =>
    {
        using var data = JsonDocument.Parse(File.ReadAllText(ChallengeData.PathTo("rsa-set5-fixtures.json")));
        var keys = data.RootElement.GetProperty("keys");
        if (number < 0 || number >= keys.GetArrayLength()) throw new ArgumentException("Unknown RSA fixture.");
        var key = keys[number];
        BigInteger p = Arithmetic.DecodeInteger(Convert.FromHexString(key.GetProperty("p_hex").GetString()!));
        BigInteger q = Arithmetic.DecodeInteger(Convert.FromHexString(key.GetProperty("q_hex").GetString()!));
        return RsaPrivateKey.FromPrimes(p, q);
    });
    public static RsaPrivateKey FixtureKeyManual(int index = 0) => ManualFixtures.GetOrAdd(index, number =>
    {
        using var data = JsonDocument.Parse(File.ReadAllText(ChallengeData.PathTo("rsa-set5-fixtures.json")));
        var keys = data.RootElement.GetProperty("keys");
        if (number < 0 || number >= keys.GetArrayLength()) throw new ArgumentException("Unknown RSA fixture.");
        var key = keys[number];
        BigInteger p = Arithmetic.DecodeIntegerManual(
            Cryptopals.Set1.Solution1_1.DecodeHexManual(key.GetProperty("p_hex").GetString()!));
        BigInteger q = Arithmetic.DecodeIntegerManual(
            Cryptopals.Set1.Solution1_1.DecodeHexManual(key.GetProperty("q_hex").GetString()!));
        return RsaPrivateKey.FromPrimes(p, q, manual: true);
    });
    public static (BigInteger Integer, byte[] Message) Solve()
    {
        var key = FixtureKey();
        return (key.DecryptInt(key.Public.EncryptInt(42)), key.DecryptBytes(key.Public.EncryptBytes(Message)));
    }
    public static (BigInteger Integer, byte[] Message) SolveManual()
    {
        var key = FixtureKeyManual();
        return (key.DecryptInt(key.Public.EncryptInt(42)),
            key.DecryptBytesManual(key.Public.EncryptBytesManual(Message)));
    }
    public static bool Challenge39()
    {
        var result = Solve();
        var manual = SolveManual();
        return Arithmetic.InvMod(17, 3120) == 2753 && result.Integer == 42
            && result.Message.SequenceEqual(Message) && manual.Integer == result.Integer
            && manual.Message.SequenceEqual(result.Message);
    }
}
