using System.Collections.Concurrent;
using System.Globalization;
using System.Numerics;
using System.Text.Json;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

/// <summary>Server-owned RSA key with CRT acceleration for repeated oracle queries.</summary>
public sealed class RsaKeyPair
{
    private const int FixturePrimalityRounds = 80;
    private readonly BigInteger _p, _q, _dp, _dq, _qInverse;
    public RsaPublicKey Public { get; }
    public int Width => checked((int)(Public.Modulus.GetBitLength() + 7) / 8);

    private RsaKeyPair(BigInteger p, BigInteger q, int exponent, bool manual, bool certifiedPadding48)
    {
        if (p <= 2 || q <= 2 || p == q || p.IsEven || q.IsEven)
            throw new ArgumentException("RSA factors must be distinct odd integers above two.");
        if (certifiedPadding48)
        {
            if (!PrattPadding48.Verify(p, q, manual))
                throw new ArgumentException("RSA factor failed Lucas certificate validation.");
        }
        else if (!Arithmetic.IsProbablePrime(p, rounds: FixturePrimalityRounds, manual: manual)
            || !Arithmetic.IsProbablePrime(q, rounds: FixturePrimalityRounds, manual: manual))
            throw new ArgumentException("RSA factor failed Miller-Rabin validation.");
        BigInteger d = Arithmetic.InvMod(exponent, (p - 1) * (q - 1));
        Public = new(p * q, exponent);
        (_p, _q, _dp, _dq, _qInverse) = (p, q, d % (p - 1), d % (q - 1), Arithmetic.InvMod(q, p));
    }

    public static RsaKeyPair FromPrimes(BigInteger p, BigInteger q, int exponent = 3,
        bool manual = false, bool certifiedPadding48 = false) =>
        new(p, q, exponent, manual, certifiedPadding48);

    public BigInteger PrivateTransform(BigInteger value)
    {
        if (value < 0 || value >= Public.Modulus)
            throw new ArgumentException("RSA representative must be in 0..n-1.");
        BigInteger left = BigInteger.ModPow(value, _dp, _p), right = BigInteger.ModPow(value, _dq, _q);
        return right + _q * Arithmetic.Mod((left - right) * _qInverse, _p);
    }

    public byte[] EncodeBlock(BigInteger value) => RsaEncoding.FixedWidth(value, Width);
    public BigInteger PrivateTransformManual(BigInteger value)
    {
        if (value < 0 || value >= Public.Modulus)
            throw new ArgumentException("RSA representative must be in 0..n-1.");
        BigInteger left = Arithmetic.ModExp(value, _dp, _p);
        BigInteger right = Arithmetic.ModExp(value, _dq, _q);
        return right + _q * Arithmetic.Mod((left - right) * _qInverse, _p);
    }
    public byte[] EncodeBlockManual(BigInteger value) => RsaEncoding.FixedWidthManual(value, Width);

}

internal static class PrattPadding48
{
    private static BigInteger Decimal(JsonElement value) =>
        BigInteger.Parse(value.GetString()!, NumberStyles.None, CultureInfo.InvariantCulture);

    private static bool SmallPrime(BigInteger value)
    {
        if (value < 2 || value >= 1_000_000) return false;
        for (BigInteger divisor = 2; divisor <= value / divisor; divisor++)
            if (value % divisor == 0) return false;
        return true;
    }

    public static bool Verify(BigInteger p, BigInteger q, bool manual)
    {
        using var data = JsonDocument.Parse(File.ReadAllText(ChallengeData.PathTo("pratt-padding48.json")));
        JsonElement roots = data.RootElement.GetProperty("roots");
        if (Decimal(roots.GetProperty("p")) != p || Decimal(roots.GetProperty("q")) != q)
            return false;
        HashSet<BigInteger> certified = [];
        BigInteger Power(BigInteger value, BigInteger exponent, BigInteger modulus) =>
            manual ? Arithmetic.ModExp(value, exponent, modulus) : BigInteger.ModPow(value, exponent, modulus);
        BigInteger Gcd(BigInteger left, BigInteger right) => manual
            ? Arithmetic.ExtendedGcd(left, right).Gcd : BigInteger.GreatestCommonDivisor(left, right);
        foreach (JsonElement row in data.RootElement.GetProperty("nodes").EnumerateArray())
        {
            BigInteger n = Decimal(row.GetProperty("n"));
            BigInteger basis = row.GetProperty("base").GetInt32();
            BigInteger[] factors = row.GetProperty("factors").EnumerateArray().Select(Decimal).ToArray();
            BigInteger product = 1;
            foreach (BigInteger factor in factors)
            {
                if (!certified.Contains(factor) && !SmallPrime(factor)) return false;
                product *= factor;
            }
            if (n <= 2 || certified.Contains(n) || product != n - 1 || Power(basis, n - 1, n) != 1)
                return false;
            if (factors.Distinct().Any(factor =>
                Gcd(Power(basis, (n - 1) / factor, n) - 1, n) != 1))
                return false;
            certified.Add(n);
        }
        return certified.Contains(p) && certified.Contains(q);
    }
}

public static class RsaEncoding
{
    private static readonly ConcurrentDictionary<int, RsaKeyPair> Fixtures = new();
    private static readonly ConcurrentDictionary<int, RsaKeyPair> ManualFixtures = new();
    public static RsaKeyPair FixtureKey(int bits) => Fixtures.GetOrAdd(bits, size =>
    {
        using var data = JsonDocument.Parse(File.ReadAllText(ChallengeData.PathTo("rsa-set6-fixtures.json")));
        if (!data.RootElement.GetProperty("keys").TryGetProperty(size.ToString(), out var entry))
            throw new ArgumentException("Unknown Set 6 RSA fixture size.");
        var key = RsaKeyPair.FromPrimes(HexInteger(entry.GetProperty("p_hex").GetString()!), HexInteger(entry.GetProperty("q_hex").GetString()!),
            certifiedPadding48: size == 768);
        if (key.Public.Modulus.GetBitLength() != size) throw new ArgumentException("Fixture modulus has the wrong bit length.");
        return key;
    });

    public static RsaKeyPair FixtureKeyManual(int bits) => ManualFixtures.GetOrAdd(bits, size =>
    {
        using var data = JsonDocument.Parse(File.ReadAllText(ChallengeData.PathTo("rsa-set6-fixtures.json")));
        if (!data.RootElement.GetProperty("keys").TryGetProperty(size.ToString(), out var entry))
            throw new ArgumentException("Unknown Set 6 RSA fixture size.");
        var key = RsaKeyPair.FromPrimes(
            HexIntegerManual(entry.GetProperty("p_hex").GetString()!),
            HexIntegerManual(entry.GetProperty("q_hex").GetString()!), manual: true,
            certifiedPadding48: size == 768);
        if (key.Public.Modulus.GetBitLength() != size)
            throw new ArgumentException("Fixture modulus has the wrong bit length.");
        return key;
    });
    public static BigInteger HexIntegerManual(string text) => Arithmetic.DecodeIntegerManual(
        Cryptopals.Set1.Solution1_1.DecodeHexManual(text.Length % 2 == 0 ? text : "0" + text));
    public static BigInteger HexInteger(string text) => Arithmetic.DecodeInteger(Convert.FromHexString(text.Length % 2 == 0 ? text : "0" + text));
    public static byte[] FixedWidth(BigInteger value, int width)
    {
        if (width < 0 || value < 0 || value >= (BigInteger.One << checked(8 * width)))
            throw new ArgumentException("Integer does not fit the requested byte width.");
        byte[] block = new byte[width];
        if (value == 0) return block;
        byte[] minimal = Arithmetic.EncodeInteger(value);
        minimal.CopyTo(block, width - minimal.Length);
        return block;
    }

    public static byte[] FixedWidthManual(BigInteger value, int width)
    {
        if (width < 0 || value < 0 || value >= (BigInteger.One << checked(8 * width)))
            throw new ArgumentException("Integer does not fit the requested byte width.");
        byte[] block = new byte[width];
        for (int index = width - 1; index >= 0; index--)
        {
            block[index] = (byte)(value & 255);
            value >>= 8;
        }
        return block;
    }

    public static byte[] Pad(byte[] message, int width, IEntropy entropy)
    {
        int count = width - message.Length - 3;
        if (count < 8) throw new ArgumentException("PKCS#1 v1.5 encryption needs at least eight padding bytes.");
        List<byte> padding = [];
        int attempts = Reliability.ByteRejectionAttempts(count);
        for (int index = 0; index < count; index++)
        {
            bool accepted = false;
            for (int attempt = 0; attempt < attempts; attempt++)
            {
                byte value = entropy.Bytes(1)[0];
                if (value == 0) continue;
                padding.Add(value);
                accepted = true;
                break;
            }
            if (!accepted)
                throw new InvalidOperationException("Nonzero padding sampling exceeded its reliability budget.");
        }
        return [0, 2, .. padding, 0, .. message];
    }

    public static byte[] Unpad(byte[] block)
    {
        if (block.Length < 11 || block[0] != 0 || block[1] != 2)
            throw new ArgumentException("Invalid PKCS#1 v1.5 encryption block.");
        int separator = Array.IndexOf(block, (byte)0, 2);
        if (separator < 10) throw new ArgumentException("Invalid PKCS#1 v1.5 padding string.");
        return block[(separator + 1)..];
    }

    public static byte[] UnpadManual(byte[] block)
    {
        if (block.Length < 11 || block[0] != 0 || block[1] != 2)
            throw new ArgumentException("Invalid PKCS#1 v1.5 encryption block.");
        int separator = 2;
        while (separator < block.Length && block[separator] != 0) separator++;
        if (separator < 10 || separator == block.Length)
            throw new ArgumentException("Invalid PKCS#1 v1.5 padding string.");
        byte[] message = new byte[block.Length - separator - 1];
        for (int index = 0; index < message.Length; index++)
            message[index] = block[separator + 1 + index];
        return message;
    }

    public static BigInteger CeilDivide(BigInteger numerator, BigInteger denominator)
    {
        if (denominator <= 0) throw new ArgumentException("Positive denominator required.");
        BigInteger quotient = BigInteger.DivRem(numerator, denominator, out var remainder);
        return remainder > 0 ? quotient + 1 : quotient;
    }
    public static BigInteger FloorDivide(BigInteger numerator, BigInteger denominator)
    {
        if (denominator <= 0) throw new ArgumentException("Positive denominator required.");
        BigInteger quotient = BigInteger.DivRem(numerator, denominator, out var remainder);
        return remainder < 0 ? quotient - 1 : quotient;
    }
}
