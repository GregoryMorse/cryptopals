using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>
/// Arithmetic and word-level flag model for the PARIS256 Go P-256 carry fault.
/// The four-limb instruction chain and point operations remain separate.
/// </summary>
internal sealed record P256SubtractionTrace(
    BigInteger WrappedDifference,
    bool Borrow,
    BigInteger CorrectionSum,
    bool Carry,
    BigInteger CorrectedWord,
    BigInteger SelectorRegister,
    BigInteger Output);

internal sealed record P256LimbSubtractionTrace(
    ulong[] DifferenceLimbs,
    bool[] Borrows,
    ulong[] CorrectedLimbs,
    bool[] Carries,
    ulong SelectorRegister,
    BigInteger Output);

internal sealed record P256InlineDoubleTrace(
    BigInteger WrappedDouble,
    bool Carry,
    BigInteger AttemptedSubtraction,
    bool Borrow,
    BigInteger Output);

internal static class P256CarryFault
{
    internal static readonly BigInteger RegisterModulus = BigInteger.One << 64;
    internal static readonly BigInteger LimbModulus = BigInteger.One << 256;
    internal static readonly BigInteger Prime =
        LimbModulus - (BigInteger.One << 224) + (BigInteger.One << 192) +
        (BigInteger.One << 96) - 1;
    internal static readonly BigInteger Gap = LimbModulus - Prime;

    private static void RequireFieldOperands(BigInteger a, BigInteger b)
    {
        if (a < 0 || a >= Prime || b < 0 || b >= Prime)
            throw new ArgumentOutOfRangeException(nameof(a),
                "P-256 subtraction needs canonical field operands.");
    }

    private static void RequireLimbOperands(BigInteger a, BigInteger b)
    {
        if (a < 0 || a >= LimbModulus || b < 0 || b >= LimbModulus)
            throw new ArgumentOutOfRangeException(nameof(a),
                "P-256 subtraction needs 256-bit limb operands.");
    }

    internal static BigInteger ReducedSubtract(BigInteger a, BigInteger b)
    {
        RequireFieldOperands(a, b);
        return b <= a ? a - b : a + Prime - b;
    }

    internal static bool Triggered(BigInteger a, BigInteger b)
    {
        RequireFieldOperands(a, b);
        return b <= a && a - b < Gap;
    }

    internal static BigInteger VulnerableSubtract(BigInteger a, BigInteger b)
    {
        BigInteger correct = ReducedSubtract(a, b);
        return Triggered(a, b) ? correct + Prime : correct;
    }

    internal static BigInteger PatchedSubtractRaw(BigInteger a, BigInteger b)
    {
        RequireLimbOperands(a, b);
        BigInteger wrapped = NumberTheory.Mod(a - b, LimbModulus);
        return a < b ? (wrapped + Prime) % LimbModulus : wrapped;
    }

    internal static P256SubtractionTrace AssemblyTrace(BigInteger a, BigInteger b)
    {
        RequireFieldOperands(a, b);
        return AssemblyTraceRaw(a, b);
    }

    internal static P256SubtractionTrace AssemblyTraceRaw(BigInteger a, BigInteger b)
    {
        RequireLimbOperands(a, b);
        bool borrow = a < b;
        BigInteger wrappedDifference = NumberTheory.Mod(a - b, LimbModulus);
        BigInteger correctionSum = wrappedDifference + Prime;
        bool carry = correctionSum >= LimbModulus;
        BigInteger correctedWord = correctionSum % LimbModulus;
        BigInteger selectorRegister =
            ((borrow ? RegisterModulus - 1 : BigInteger.Zero) + (carry ? 1 : 0)) %
            RegisterModulus;
        BigInteger output = selectorRegister.IsZero ? correctedWord : wrappedDifference;
        return new(wrappedDifference, borrow, correctionSum, carry, correctedWord,
            selectorRegister, output);
    }

    private static ulong[] SplitLimbs(BigInteger value)
    {
        BigInteger mask = RegisterModulus - 1;
        return Enumerable.Range(0, 4)
            .Select(index => (ulong)((value >> (64 * index)) & mask)).ToArray();
    }

    private static BigInteger JoinLimbs(ulong[] values) =>
        values.Select((value, index) => (BigInteger)value << (64 * index))
            .Aggregate(BigInteger.Zero,
            (sum, value) => sum + value);

    internal static P256InlineDoubleTrace AssemblyInlineDouble(BigInteger value)
    {
        if (value < 0 || value >= LimbModulus)
            throw new ArgumentOutOfRangeException(nameof(value),
                "Inline P-256 doubling needs a 256-bit limb.");
        BigInteger doubled = 2 * value;
        BigInteger wrapped = doubled % LimbModulus;
        bool carry = doubled >= LimbModulus;
        BigInteger attempted = NumberTheory.Mod(wrapped - Prime, LimbModulus);
        bool borrow = doubled < Prime;
        return new(wrapped, carry, attempted, borrow,
            borrow ? wrapped : attempted);
    }

    internal static P256LimbSubtractionTrace AssemblyLimbTrace(BigInteger a, BigInteger b)
    {
        RequireFieldOperands(a, b);
        return AssemblyLimbTraceRaw(a, b);
    }

    internal static P256LimbSubtractionTrace AssemblyLimbTraceRaw(BigInteger a, BigInteger b)
    {
        RequireLimbOperands(a, b);
        ulong[] left = SplitLimbs(a), right = SplitLimbs(b);
        ulong[] difference = new ulong[4], corrected = new ulong[4];
        bool[] borrows = new bool[4], carries = new bool[4];
        bool borrow = false, carry = false;
        for (int index = 0; index < 4; index++)
        {
            bool nextBorrow = left[index] < right[index] ||
                (borrow && left[index] == right[index]);
            difference[index] = unchecked(left[index] - right[index] -
                (borrow ? 1UL : 0UL));
            borrow = nextBorrow;
            borrows[index] = borrow;
        }
        ulong[] modulus = SplitLimbs(Prime);
        for (int index = 0; index < 4; index++)
        {
            UInt128 raw = (UInt128)difference[index] + modulus[index] +
                (carry ? 1u : 0u);
            carry = raw >= ((UInt128)1 << 64);
            corrected[index] = unchecked((ulong)raw);
            carries[index] = carry;
        }
        ulong selector = unchecked((borrow ? ulong.MaxValue : 0UL) +
            (carry ? 1UL : 0UL));
        return new(difference, borrows, corrected, carries, selector,
            JoinLimbs(selector == 0 ? corrected : difference));
    }
}
