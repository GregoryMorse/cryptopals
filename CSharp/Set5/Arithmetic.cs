using System.Buffers.Binary;
using System.Numerics;

namespace Cryptopals.Set5;

public static class Arithmetic
{
    public static BigInteger Mod(BigInteger value, BigInteger modulus)
    {
        if (modulus <= 0) throw new ArgumentException("Modulus must be positive.");
        return (value % modulus + modulus) % modulus;
    }

    public static byte[] EncodeInteger(BigInteger value)
    {
        if (value < 0) throw new ArgumentException("Integer must be nonnegative.");
        return value.ToByteArray(isUnsigned: true, isBigEndian: true);
    }

    public static BigInteger DecodeInteger(byte[] data) => new(data, isUnsigned: true, isBigEndian: true);

    public static byte[] EncodeIntegerManual(BigInteger value)
    {
        if (value < 0) throw new ArgumentException("Integer must be nonnegative.");
        if (value == 0) return [0];
        var digits = new List<byte>();
        while (value > 0)
        {
            digits.Add((byte)(value & 255));
            value >>= 8;
        }
        digits.Reverse();
        return digits.ToArray();
    }

    public static BigInteger DecodeIntegerManual(ReadOnlySpan<byte> data)
    {
        BigInteger value = 0;
        foreach (byte digit in data)
            value = 256 * value + digit;
        return value;
    }

    public static byte[] EncodeFields(params BigInteger[] values)
    {
        using var output = new MemoryStream();
        foreach (BigInteger value in values)
        {
            byte[] field = EncodeInteger(value), length = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)field.Length));
            output.Write(length);
            output.Write(field);
        }
        return output.ToArray();
    }

    public static byte[] EncodeUtf8Manual(string text)
    {
        var result = new List<byte>();
        for (int index = 0; index < text.Length; index++)
        {
            uint code = text[index];
            if (code is >= 0xd800 and <= 0xdbff)
            {
                if (index + 1 >= text.Length || text[index + 1] is < '\udc00' or > '\udfff')
                    throw new ArgumentException("UTF-8 cannot encode an isolated surrogate.");
                code = 0x10000u + ((code - 0xd800u) << 10) + ((uint)text[++index] - 0xdc00u);
            }
            else if (code is >= 0xdc00 and <= 0xdfff)
                throw new ArgumentException("UTF-8 cannot encode an isolated surrogate.");
            if (code < 0x80) result.Add((byte)code);
            else if (code < 0x800)
            {
                result.Add((byte)(0xc0 | (code >> 6)));
                result.Add((byte)(0x80 | (code & 0x3f)));
            }
            else if (code < 0x10000)
            {
                result.Add((byte)(0xe0 | (code >> 12)));
                result.Add((byte)(0x80 | ((code >> 6) & 0x3f)));
                result.Add((byte)(0x80 | (code & 0x3f)));
            }
            else
            {
                result.Add((byte)(0xf0 | (code >> 18)));
                result.Add((byte)(0x80 | ((code >> 12) & 0x3f)));
                result.Add((byte)(0x80 | ((code >> 6) & 0x3f)));
                result.Add((byte)(0x80 | (code & 0x3f)));
            }
        }
        return result.ToArray();
    }

    public static byte[] EncodeFieldsManual(params BigInteger[] values)
    {
        var result = new List<byte>();
        foreach (BigInteger value in values)
        {
            byte[] field = EncodeIntegerManual(value);
            uint length = checked((uint)field.Length);
            for (int shift = 24; shift >= 0; shift -= 8)
                result.Add((byte)(length >> shift));
            result.AddRange(field);
        }
        return result.ToArray();
    }

    public static BigInteger RandomBelow(BigInteger bound, IEntropy entropy)
    {
        if (bound <= 0) throw new ArgumentException("Bound must be positive.");
        int bits = checked((int)bound.GetBitLength());
        BigInteger mask = (BigInteger.One << bits) - 1;
        for (int attempt = 0; attempt < Reliability.UniformRejectionAttempts; attempt++)
        {
            BigInteger value = DecodeInteger(entropy.Bytes((bits + 7) / 8)) & mask;
            if (value < bound) return value;
        }
        throw new InvalidOperationException("Uniform rejection sampling exceeded its reliability budget.");
    }

    public static BigInteger RandomBelowManual(BigInteger bound, IEntropy entropy)
    {
        if (bound <= 0) throw new ArgumentException("Bound must be positive.");
        int bits = checked((int)bound.GetBitLength());
        BigInteger rangeSize = BigInteger.One << bits;
        for (int attempt = 0; attempt < Reliability.UniformRejectionAttempts; attempt++)
        {
            BigInteger value = DecodeIntegerManual(entropy.Bytes((bits + 7) / 8)) % rangeSize;
            if (value < bound) return value;
        }
        throw new InvalidOperationException("Uniform rejection sampling exceeded its reliability budget.");
    }

    public static BigInteger ModExp(BigInteger value, BigInteger exponent, BigInteger modulus)
    {
        if (exponent < 0 || modulus <= 0)
            throw new ArgumentException("Use a nonnegative exponent and positive modulus.");
        BigInteger result = 1 % modulus;
        value = Mod(value, modulus);
        while (exponent > 0)
        {
            if (!exponent.IsEven) result = result * value % modulus;
            value = value * value % modulus;
            exponent >>= 1;
        }
        return result;
    }

    public static (BigInteger Gcd, BigInteger X, BigInteger Y) ExtendedGcd(BigInteger a, BigInteger b)
    {
        (BigInteger oldR, BigInteger r) = (BigInteger.Abs(a), BigInteger.Abs(b));
        (BigInteger oldS, BigInteger s, BigInteger oldT, BigInteger t) = (1, 0, 0, 1);
        while (r != 0)
        {
            BigInteger quotient = oldR / r;
            (oldR, r) = (r, oldR - quotient * r);
            (oldS, s) = (s, oldS - quotient * s);
            (oldT, t) = (t, oldT - quotient * t);
        }
        return (oldR, a >= 0 ? oldS : -oldS, b >= 0 ? oldT : -oldT);
    }

    public static BigInteger InvMod(BigInteger value, BigInteger modulus)
    {
        if (modulus <= 1) throw new ArgumentException("Inverse modulus must exceed one.");
        var (divisor, coefficient, _) = ExtendedGcd(value, modulus);
        if (divisor != 1) throw new ArgumentException("Value has no multiplicative inverse.");
        return Mod(coefficient, modulus);
    }

    public static BigInteger IntegerRoot(BigInteger value, int degree = 3)
    {
        if (value < 0 || degree < 1) throw new ArgumentException("Use a nonnegative value and positive degree.");
        if (value < 2 || degree == 1) return value;
        long bits = value.GetBitLength();
        if (degree >= bits) return 1;
        BigInteger estimate = BigInteger.One << checked((int)((bits + degree - 1) / degree));
        while (true)
        {
            BigInteger updated = ((degree - 1) * estimate + value / BigInteger.Pow(estimate, degree - 1)) / degree;
            if (updated >= estimate) return estimate;
            estimate = updated;
        }
    }

    public static bool IsProbablePrime(BigInteger value, int rounds = Reliability.PrimalityRounds,
        IEntropy? entropy = null, bool manual = false)
    {
        if (rounds < 1) throw new ArgumentException("Use at least one Miller-Rabin round.");
        int[] small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
        if (small.Any(prime => value == prime)) return true;
        if (value < 2 || small.Any(prime => value % prime == 0)) return false;
        BigInteger odd = value - 1;
        int shifts = 0;
        while (odd.IsEven) { odd >>= 1; shifts++; }
        IEntropy source = entropy ?? new SecureEntropy();
        IEnumerable<BigInteger> bases = value < (BigInteger.One << 64)
            ? new ulong[] { 2, 325, 9375, 28178, 450775, 9780504, 1795265022 }.Select(v => new BigInteger(v))
            : Enumerable.Range(0, rounds).Select(_ => 2 + (manual
                ? RandomBelowManual(value - 3, source) : RandomBelow(value - 3, source)));
        foreach (BigInteger basis in bases)
        {
            BigInteger reduced = basis % value;
            if (reduced == 0) continue;
            BigInteger witness = ModExp(reduced, odd, value);
            if (witness == 1 || witness == value - 1) continue;
            bool passed = false;
            for (int i = 0; i < shifts - 1; i++)
            {
                witness = witness * witness % value;
                if (witness == value - 1) { passed = true; break; }
            }
            if (!passed) return false;
        }
        return true;
    }

    public static BigInteger GeneratePrime(int bits, int exponent = 3, IEntropy? entropy = null,
        int candidateLimit = Reliability.PrimeCandidateLimit, bool manual = false)
    {
        if (bits < 16 || exponent < 3 || exponent % 2 == 0 || candidateLimit < 1)
            throw new ArgumentException("Use at least 16 bits and an odd exponent of at least three.");
        IEntropy source = entropy ?? new SecureEntropy();
        for (int attempt = 0; attempt < candidateLimit; attempt++)
        {
            BigInteger word = manual
                ? RandomBelowManual(BigInteger.One << bits, source)
                : RandomBelow(BigInteger.One << bits, source);
            BigInteger candidate = manual
                ? (BigInteger.One << (bits - 1))
                    + 2 * ((word / 2) % (BigInteger.One << (bits - 2))) + 1
                : word | (BigInteger.One << (bits - 1)) | 1;
            BigInteger divisor = manual
                ? ExtendedGcd(candidate - 1, exponent).Gcd
                : BigInteger.GreatestCommonDivisor(candidate - 1, exponent);
            if (divisor == 1 && IsProbablePrime(candidate, entropy: source, manual: manual))
                return candidate;
        }
        throw new InvalidOperationException("Prime generation exceeded its candidate budget.");
    }
}
