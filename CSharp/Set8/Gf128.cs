using System.Numerics;

namespace Cryptopals.Set8;

internal sealed record PolynomialFactor(UInt128[] Coefficients, int Multiplicity);
internal sealed record PolynomialFactorization(UInt128 LeadingCoefficient, PolynomialFactor[] Factors)
{
    public UInt128[] Reconstruct()
    {
        UInt128[] result = [LeadingCoefficient];
        foreach (PolynomialFactor factor in Factors)
            for (int copy = 0; copy < factor.Multiplicity; copy++)
                result = Gf128.MultiplyPoly(result, factor.Coefficients);
        return result;
    }
}

internal static class Gf128
{
    public const int FieldBits = 128;
    private static readonly UInt128 Reduction = 0x87;
    private static readonly byte[] Reverse = BuildReverseTable();

    private static byte[] BuildReverseTable()
    {
        byte[] result = new byte[256];
        for (int value = 0; value < result.Length; value++)
            result[value] = ReverseByte((byte)value);
        return result;
    }

    private static byte ReverseByte(byte value)
    {
        byte reversed = 0;
        for (int bit = 0; bit < 8; bit++)
        {
            reversed = (byte)((reversed << 1) | (value & 1));
            value >>= 1;
        }
        return reversed;
    }

    public static UInt128 Multiply(UInt128 left, UInt128 right)
    {
        UInt128 result = 0;
        while (right != 0)
        {
            if ((right & 1) != 0) result ^= left;
            right >>= 1;
            bool carry = (left >> (FieldBits - 1)) != 0;
            left <<= 1;
            if (carry) left ^= Reduction;
        }
        return result;
    }

    public static UInt128 Power(UInt128 value, BigInteger exponent)
    {
        if (exponent.Sign < 0)
            return Power(Inverse(value), BigInteger.Negate(exponent));
        UInt128 result = 1;
        while (exponent > 0)
        {
            if (!exponent.IsEven) result = Multiply(result, value);
            value = Multiply(value, value);
            exponent >>= 1;
        }
        return result;
    }
    public static UInt128 Inverse(UInt128 value) => value == 0
        ? throw new ArgumentException("Zero has no field inverse.")
        : Power(value, (BigInteger.One << FieldBits) - 2);
    public static UInt128 SquareRoot(UInt128 value)
    {
        for (int index = 0; index < FieldBits - 1; index++) value = Multiply(value, value);
        return value;
    }

    public static UInt128 FromBlock(ReadOnlySpan<byte> block)
    {
        if (block.Length != 16) throw new ArgumentException("Field block must be 16 bytes.");
        UInt128 result = 0;
        for (int index = 15; index >= 0; index--) result = (result << 8) | Reverse[block[index]];
        return result;
    }
    public static byte[] ToBlock(UInt128 value)
    {
        byte[] encoded = new byte[16];
        for (int index = 0; index < 16; index++) { encoded[index] = Reverse[(byte)value]; value >>= 8; }
        return encoded;
    }
    public static string Hex(UInt128 value) => Convert.ToHexStringLower(ToBlock(value));
    public static string CanonicalHex(UInt128 value) => value.ToString("x32");

    private static T[] CopyList<T>(IReadOnlyList<T> values)
    {
        T[] result = new T[values.Count];
        for (int index = 0; index < result.Length; index++)
            result[index] = values[index];
        return result;
    }

    private static UInt128[] Trim(UInt128[] values)
    {
        int length = values.Length;
        while (length > 0 && values[length - 1] == 0)
            length--;
        UInt128[] result = new UInt128[length];
        for (int index = 0; index < length; index++)
            result[index] = values[index];
        return result;
    }

    private static bool EqualPoly(UInt128[] left, UInt128[] right)
    {
        if (left.Length != right.Length)
            return false;
        for (int index = 0; index < left.Length; index++)
            if (left[index] != right[index])
                return false;
        return true;
    }

    internal static UInt128[] Add(UInt128[] left, UInt128[] right)
    {
        UInt128[] result = new UInt128[Math.Max(left.Length, right.Length)];
        for (int index = 0; index < result.Length; index++)
            result[index] = (index < left.Length ? left[index] : 0) ^
                (index < right.Length ? right[index] : 0);
        return Trim(result);
    }
    public static UInt128[] MultiplyPoly(UInt128[] left, UInt128[] right)
    {
        if (left.Length == 0 || right.Length == 0) return [];
        UInt128[] result = new UInt128[left.Length + right.Length - 1];
        for (int i = 0; i < left.Length; i++)
            for (int j = 0; j < right.Length; j++) result[i + j] ^= Multiply(left[i], right[j]);
        return Trim(result);
    }
    internal static (UInt128[] Quotient, UInt128[] Remainder) DivRem(UInt128[] dividend, UInt128[] divisor)
    {
        dividend = Trim(dividend);
        divisor = Trim(divisor);
        if (divisor.Length == 0) throw new DivideByZeroException();
        List<UInt128> remainder = [];
        for (int index = 0; index < dividend.Length; index++)
            remainder.Add(dividend[index]);
        UInt128[] quotient = new UInt128[Math.Max(0, dividend.Length - divisor.Length + 1)];
        UInt128 leadingInverse = Inverse(divisor[^1]);
        while (remainder.Count >= divisor.Length)
        {
            UInt128 coefficient = Multiply(remainder[^1], leadingInverse);
            int offset = remainder.Count - divisor.Length;
            quotient[offset] ^= coefficient;
            for (int index = 0; index < divisor.Length; index++)
                remainder[offset + index] ^= Multiply(coefficient, divisor[index]);
            while (remainder.Count > 0 && remainder[^1] == 0)
                remainder.RemoveAt(remainder.Count - 1);
        }
        return (Trim(quotient), CopyList(remainder));
    }
    private static UInt128[] Mod(UInt128[] value, UInt128[] modulus) => DivRem(value, modulus).Remainder;
    private static UInt128[] Monic(UInt128[] value)
    {
        if (value.Length == 0) return [];
        UInt128 factor = Inverse(value[^1]);
        UInt128[] result = new UInt128[value.Length];
        for (int index = 0; index < value.Length; index++)
            result[index] = Multiply(value[index], factor);
        return Trim(result);
    }
    internal static UInt128[] Gcd(UInt128[] left, UInt128[] right)
    {
        left = Trim(left);
        right = Trim(right);
        while (right.Length > 0) (left, right) = (right, Mod(left, right));
        return Monic(left);
    }
    private static UInt128[] Derivative(UInt128[] value)
    {
        UInt128[] result = new UInt128[Math.Max(0, value.Length - 1)];
        for (int index = 1; index < value.Length; index++)
            if ((index & 1) != 0)
                result[index - 1] = value[index];
        return Trim(result);
    }

    private static bool IsOne(UInt128[] value) => value.Length == 1 && value[0] == 1;

    private static T[] ManualInsertionSort<T>(IReadOnlyList<T> values, Comparison<T> compare)
    {
        List<T> ordered = [];
        for (int source = values.Count - 1; source >= 0; source--)
        {
            int index = 0;
            while (index < ordered.Count && compare(values[source], ordered[index]) > 0)
                index++;
            ordered.Insert(index, values[source]);
        }
        T[] result = new T[ordered.Count];
        for (int index = 0; index < result.Length; index++)
            result[index] = ordered[index];
        return result;
    }

    private static int CompareFactorKeys(PolynomialFactor left, PolynomialFactor right)
    {
        int compared = left.Coefficients.Length.CompareTo(right.Coefficients.Length);
        if (compared != 0) return compared;
        for (int index = 0; index < left.Coefficients.Length; index++)
        {
            if (left.Coefficients[index] < right.Coefficients[index]) return -1;
            if (left.Coefficients[index] > right.Coefficients[index]) return 1;
        }
        return 0;
    }

    private static UInt128[] ExactQuotient(UInt128[] dividend, UInt128[] divisor)
    {
        var (quotient, remainder) = DivRem(dividend, divisor);
        if (remainder.Length != 0)
            throw new ArithmeticException("Polynomial division was not exact.");
        return quotient;
    }

    public static PolynomialFactor[] SquareFreeDecomposition(UInt128[] value, bool manualSort = false)
    {
        value = Monic(Trim(value));
        if (value.Length == 0)
            throw new ArgumentException("Zero polynomial has no finite factorization.");
        if (value.Length == 1)
            return [];
        UInt128[] repeated = Gcd(value, Derivative(value));
        UInt128[] remaining = ExactQuotient(value, repeated);
        List<PolynomialFactor> factors = [];
        int multiplicity = 1;
        while (!IsOne(remaining))
        {
            UInt128[] shared = Gcd(remaining, repeated);
            UInt128[] layer = ExactQuotient(remaining, shared);
            if (!IsOne(layer))
                factors.Add(new(layer, multiplicity));
            remaining = shared;
            repeated = ExactQuotient(repeated, shared);
            multiplicity++;
        }
        if (!IsOne(repeated))
        {
            for (int index = 1; index < repeated.Length; index += 2)
                if (repeated[index] != 0)
                    throw new ArithmeticException("Inseparable remainder is not a square.");
            UInt128[] root = new UInt128[(repeated.Length + 1) / 2];
            for (int index = 0; index < root.Length; index++)
                root[index] = SquareRoot(repeated[index * 2]);
            foreach (PolynomialFactor factor in SquareFreeDecomposition(Trim(root), manualSort))
                factors.Add(new(factor.Coefficients, 2 * factor.Multiplicity));
        }
        return manualSort
            ? ManualInsertionSort(factors,
                (left, right) => left.Multiplicity.CompareTo(right.Multiplicity))
            : factors.OrderBy(factor => factor.Multiplicity).ToArray();
    }

    public static UInt128[] SquareFreePart(UInt128[] value)
    {
        UInt128[] result = [1];
        foreach (PolynomialFactor layer in SquareFreeDecomposition(value))
            result = MultiplyPoly(result, layer.Coefficients);
        return result;
    }

    private static UInt128[] Frobenius(UInt128[] value, UInt128[] modulus, int steps = FieldBits)
    {
        for (int step = 0; step < steps; step++)
            value = Mod(MultiplyPoly(value, value), modulus);
        return value;
    }

    public static (UInt128[] Polynomial, int Degree)[] DistinctDegreeFactorization(UInt128[] value)
    {
        value = Monic(Trim(value));
        if (value.Length == 0)
            throw new ArgumentException("Zero polynomial has no finite factorization.");
        if (!IsOne(Gcd(value, Derivative(value))))
            throw new ArgumentException("Distinct-degree input must be square-free.");
        UInt128[] x = [0, 1];
        UInt128[] frobenius = Mod(x, value);
        int degree = 1;
        List<(UInt128[] Polynomial, int Degree)> factors = [];
        while (2 * degree <= value.Length - 1)
        {
            frobenius = Frobenius(frobenius, value);
            UInt128[] layer = Gcd(value, Add(frobenius, x));
            if (!IsOne(layer))
            {
                factors.Add((layer, degree));
                value = ExactQuotient(value, layer);
                frobenius = Mod(frobenius, value);
            }
            degree++;
        }
        if (!IsOne(value))
            factors.Add((value, value.Length - 1));
        return CopyList(factors);
    }

    public static UInt128[] PowMod(UInt128[] value, BigInteger exponent, UInt128[] modulus)
    {
        if (exponent.Sign < 0)
            throw new ArgumentOutOfRangeException(nameof(exponent), "Polynomial exponent must be nonnegative.");
        UInt128[] result = Mod([1], modulus);
        value = Mod(value, modulus);
        while (exponent > 0)
        {
            if (!exponent.IsEven)
                result = Mod(MultiplyPoly(result, value), modulus);
            value = Mod(MultiplyPoly(value, value), modulus);
            exponent >>= 1;
        }
        return result;
    }

    private static UInt128[] Trace(UInt128[] seed, UInt128[] modulus, int steps = FieldBits)
    {
        UInt128[] trace = [], term = Mod(seed, modulus);
        for (int index = 0; index < steps; index++)
        {
            trace = Add(trace, term); term = Mod(MultiplyPoly(term, term), modulus);
        }
        return trace;
    }
    private static IEnumerable<UInt128[]> TraceSeeds()
    {
        for (UInt128 counter = 1; counter <= 8; counter++)
            yield return [counter, 1, Multiply(counter, counter) ^ 1];
        for (int bit = FieldBits - 1; bit >= 0; bit--)
            yield return [0, (UInt128)1 << bit];
    }
    private static void SplitLinear(UInt128[] value, List<UInt128[]> output)
    {
        if (value.Length == 2) { output.Add(Monic(value)); return; }
        // The final 128 seeds span the field; the prelude usually splits first.
        foreach (UInt128[] seed in TraceSeeds())
        {
            UInt128[] divisor = Gcd(Trace(seed, value), value);
            if (divisor.Length is <= 1 || divisor.Length >= value.Length) continue;
            SplitLinear(divisor, output);
            SplitLinear(ExactQuotient(value, divisor), output);
            return;
        }
        throw new ArithmeticException("Field trace basis failed to separate distinct roots.");
    }

    private static UInt128[][]? TryFactorSplit(UInt128[] value, UInt128[] divisor, int degree)
    {
        if (divisor.Length <= 1 || divisor.Length >= value.Length)
            return null;
        UInt128[][] left = EqualDegreeFactorization(divisor, degree);
        UInt128[][] right = EqualDegreeFactorization(ExactQuotient(value, divisor), degree);
        UInt128[][] result = new UInt128[left.Length + right.Length][];
        for (int index = 0; index < left.Length; index++)
            result[index] = left[index];
        for (int index = 0; index < right.Length; index++)
            result[left.Length + index] = right[index];
        return result;
    }

    internal static BigInteger CubicExponent(int degree)
    {
        if (degree < 0)
            throw new ArgumentOutOfRangeException(nameof(degree));
        int width = checked(FieldBits * degree);
        BigInteger exponent = BigInteger.Zero;
        for (int bit = 0; bit < width; bit += 2)
            exponent += BigInteger.One << bit;
        return exponent;
    }

    public static UInt128[][] EqualDegreeFactorization(UInt128[] value, int degree)
    {
        value = Monic(Trim(value));
        int size = value.Length - 1;
        if (degree < 1 || size < degree || size % degree != 0)
            throw new ArgumentException("Invalid equal-degree factorization dimensions.");
        if (size == degree)
            return [value];
        if (degree == 1)
        {
            List<UInt128[]> factors = [];
            SplitLinear(value, factors);
            return CopyList(factors);
        }
        BigInteger exponent = CubicExponent(degree);
        for (UInt128 counter = 1; counter <= 8; counter++)
        {
            UInt128[] seed = [counter, 1, Multiply(counter, counter) ^ 1];
            UInt128[] divisor = Gcd(seed, value);
            UInt128[][]? split = TryFactorSplit(value, divisor, degree);
            if (split is not null)
                return split;
            if (IsOne(divisor))
            {
                divisor = Gcd(Add(PowMod(seed, exponent, value), [1]), value);
                split = TryFactorSplit(value, divisor, degree);
                if (split is not null)
                    return split;
            }
        }
        // Absolute traces lie in F₂ in every degree-d CRT component. All
        // coefficient monomials span the residue algebra; constants cannot
        // distinguish equal-degree components, so only positive powers matter.
        for (int powerIndex = 1; powerIndex < size; powerIndex++)
            for (int bit = FieldBits - 1; bit >= 0; bit--)
            {
                UInt128[] seed = new UInt128[powerIndex + 1];
                seed[powerIndex] = (UInt128)1 << bit;
                UInt128[] divisor = Gcd(Trace(seed, value, checked(FieldBits * degree)), value);
                UInt128[][]? split = TryFactorSplit(value, divisor, degree);
                if (split is not null)
                    return split;
            }
        throw new ArithmeticException("Complete trace basis failed to split equal-degree factors.");
    }

    public static bool IsIrreducible(UInt128[] value, bool manualControls = false)
    {
        value = Monic(Trim(value));
        int degree = value.Length - 1;
        if (degree < 1)
            return false;
        List<int> primes = [];
        int remaining = degree;
        for (int divisor = 2; divisor <= remaining / divisor; divisor++)
            if (remaining % divisor == 0)
            {
                primes.Add(divisor);
                while (remaining % divisor == 0)
                    remaining /= divisor;
            }
        if (remaining > 1)
            primes.Add(remaining);
        List<int> checkSteps = [];
        foreach (int prime in primes)
            checkSteps.Add(degree / prime);
        HashSet<int>? fastSteps = manualControls ? null : checkSteps.ToHashSet();
        UInt128[] x = Mod([0, 1], value);
        UInt128[] frobenius = x;
        for (int step = 1; step <= degree; step++)
        {
            frobenius = Frobenius(frobenius, value);
            bool targeted = false;
            if (manualControls)
            {
                foreach (int target in checkSteps)
                    if (target == step)
                    {
                        targeted = true;
                        break;
                    }
            }
            else
                targeted = fastSteps!.Contains(step);
            if (targeted && !IsOne(Gcd(value, Add(frobenius, x))))
                return false;
        }
        return manualControls ? EqualPoly(frobenius, x) : frobenius.SequenceEqual(x);
    }

    internal static bool CertifiesFactorization(UInt128[] value,
        PolynomialFactorization result, bool manualControls = false)
    {
        if (value.Length == 0 ||
            !(manualControls ? EqualPoly(Trim(value), value) : Trim(value).SequenceEqual(value)) ||
            result.LeadingCoefficient != value[^1])
            return false;
        int remainingDegree = value.Length - 1;
        foreach (PolynomialFactor factor in result.Factors)
        {
            int degree = factor.Coefficients.Length - 1;
            if (factor.Multiplicity <= 0 || degree <= 0 ||
                (long)factor.Multiplicity * degree > remainingDegree ||
                !(manualControls
                    ? EqualPoly(Trim(factor.Coefficients), factor.Coefficients)
                    : Trim(factor.Coefficients).SequenceEqual(factor.Coefficients)) ||
                !(manualControls
                    ? EqualPoly(Monic(factor.Coefficients), factor.Coefficients)
                    : Monic(factor.Coefficients).SequenceEqual(factor.Coefficients)) ||
                !IsIrreducible(factor.Coefficients, manualControls))
                return false;
            remainingDegree -= factor.Multiplicity * degree;
        }
        return remainingDegree == 0 && (manualControls
            ? EqualPoly(result.Reconstruct(), value)
            : result.Reconstruct().SequenceEqual(value));
    }

    public static PolynomialFactorization FactorPolynomial(UInt128[] value, bool manualSort = false)
    {
        value = Trim(value);
        if (value.Length == 0)
            throw new ArgumentException("Zero polynomial has every field element as a root.");
        List<PolynomialFactor> factors = [];
        foreach (PolynomialFactor layer in SquareFreeDecomposition(value, manualSort))
            foreach (var (group, degree) in DistinctDegreeFactorization(layer.Coefficients))
            {
                UInt128[][] leaves = EqualDegreeFactorization(group, degree);
                if (manualSort)
                {
                    foreach (UInt128[] factor in leaves)
                        factors.Add(new PolynomialFactor(factor, layer.Multiplicity));
                }
                else
                    factors.AddRange(leaves.Select(factor =>
                        new PolynomialFactor(factor, layer.Multiplicity)));
            }
        PolynomialFactor[] ordered = manualSort
            ? ManualInsertionSort(factors, CompareFactorKeys)
            : factors.OrderBy(factor => factor.Coefficients.Length)
                .ThenBy(factor => string.Concat(factor.Coefficients.Select(CanonicalHex)),
                    StringComparer.Ordinal)
                .ToArray();
        PolynomialFactorization result = new(value[^1], ordered);
        if (!CertifiesFactorization(value, result, manualSort))
            throw new ArithmeticException("Factorization postcondition failed.");
        return result;
    }

    public static UInt128[] LinearRoots(UInt128[] polynomial, bool manualSort = false)
    {
        PolynomialFactorization factorization = FactorPolynomial(polynomial, manualSort);
        List<UInt128> extracted = [];
        foreach (PolynomialFactor factor in factorization.Factors)
            if (factor.Coefficients.Length == 2)
                extracted.Add(factor.Coefficients[0]);
        UInt128[] roots;
        if (manualSort)
        {
            // The manual factor key has already ordered all monic linear roots.
            roots = new UInt128[extracted.Count];
            for (int index = 0; index < extracted.Count; index++)
                roots[index] = extracted[index];
            foreach (UInt128 root in roots)
                if (Mod(polynomial, [root, 1]).Length != 0)
                    throw new ArithmeticException("Factorization returned a non-root.");
        }
        else
        {
            roots = extracted.Order().ToArray();
            if (!roots.All(root => Mod(polynomial, [root, 1]).Length == 0))
                throw new ArithmeticException("Factorization returned a non-root.");
        }
        return roots;
    }

    public static UInt128[] Polynomial(params UInt128[] values) => Trim(values);
}
