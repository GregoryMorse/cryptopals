using System.Numerics;
using Cryptopals.Set5;

namespace Cryptopals.Set8;

internal sealed record SchoofCount(BigInteger Field, BigInteger A, BigInteger B,
    BigInteger Order, BigInteger Trace, BigInteger Modulus,
    (int Prime, int Residue)[] Residues);

/// <summary>Polynomial arithmetic over F_p, low coefficient first.</summary>
internal sealed class PolynomialField(BigInteger prime)
{
    internal BigInteger Prime { get; } = prime;
    internal BigInteger Mod(BigInteger value) => NumberTheory.Mod(value, Prime);
    internal BigInteger[] Normalize(IEnumerable<BigInteger> source)
    {
        List<BigInteger> values = source.Select(Mod).ToList();
        while (values.Count > 0 && values[^1].IsZero) values.RemoveAt(values.Count - 1);
        return [.. values];
    }
    internal BigInteger[] Add(BigInteger[] left, BigInteger[] right) => Normalize(
        Enumerable.Range(0, Math.Max(left.Length, right.Length)).Select(index =>
            (index < left.Length ? left[index] : 0) + (index < right.Length ? right[index] : 0)));
    internal BigInteger[] Neg(BigInteger[] value) => Normalize(value.Select(x => -x));
    private static BigInteger[] SchoolbookConvolution(BigInteger[] left, BigInteger[] right)
    {
        if (left.Length == 0 || right.Length == 0) return [];
        BigInteger[] result = new BigInteger[left.Length + right.Length - 1];
        for (int i = 0; i < left.Length; i++)
            for (int j = 0; j < right.Length; j++) result[i + j] += left[i] * right[j];
        return result;
    }
    private static BigInteger[] Convolution(BigInteger[] left, BigInteger[] right)
    {
        if (left.Length == 0 || right.Length == 0) return [];
        int shortLength = Math.Min(left.Length, right.Length);
        int longLength = Math.Max(left.Length, right.Length);
        if (shortLength < 64 || longLength > 2 * shortLength)
            return SchoolbookConvolution(left, right);

        int split = longLength / 2;
        BigInteger[] leftLow = left[..Math.Min(split, left.Length)];
        BigInteger[] leftHigh = left[Math.Min(split, left.Length)..];
        BigInteger[] rightLow = right[..Math.Min(split, right.Length)];
        BigInteger[] rightHigh = right[Math.Min(split, right.Length)..];
        BigInteger[] low = Convolution(leftLow, rightLow);
        BigInteger[] high = Convolution(leftHigh, rightHigh);
        static BigInteger[] SumHalves(BigInteger[] low, BigInteger[] high)
        {
            BigInteger[] sum = new BigInteger[Math.Max(low.Length, high.Length)];
            for (int i = 0; i < sum.Length; i++)
                sum[i] = (i < low.Length ? low[i] : 0) +
                    (i < high.Length ? high[i] : 0);
            return sum;
        }
        BigInteger[] middle = Convolution(
            SumHalves(leftLow, leftHigh), SumHalves(rightLow, rightHigh));
        for (int i = 0; i < low.Length; i++) middle[i] -= low[i];
        for (int i = 0; i < high.Length; i++) middle[i] -= high[i];

        BigInteger[] result = new BigInteger[left.Length + right.Length - 1];
        static void AddAt(BigInteger[] result, BigInteger[] part, int offset)
        {
            for (int i = 0; i < part.Length; i++) result[offset + i] += part[i];
        }
        AddAt(result, low, 0);
        AddAt(result, middle, split);
        AddAt(result, high, 2 * split);
        return result;
    }
    internal BigInteger[] Mul(BigInteger[] left, BigInteger[] right) =>
        Normalize(Convolution(left, right));
    internal BigInteger[] MulReference(BigInteger[] left, BigInteger[] right) =>
        Normalize(SchoolbookConvolution(left, right));
    internal (BigInteger[] Quotient, BigInteger[] Remainder) Div(BigInteger[] left, BigInteger[] right)
    {
        if (right.Length == 0) throw new DivideByZeroException("Zero polynomial.");
        List<BigInteger> remainder = [.. Normalize(left)];
        BigInteger[] quotient = new BigInteger[Math.Max(0, remainder.Count - right.Length + 1)];
        BigInteger inverse = NumberTheory.Inverse(right[^1], Prime);
        while (remainder.Count >= right.Length)
        {
            int offset = remainder.Count - right.Length;
            BigInteger factor = Mod(remainder[^1] * inverse);
            quotient[offset] = factor;
            for (int i = 0; i < right.Length; i++)
                remainder[offset + i] = Mod(remainder[offset + i] - factor * right[i]);
            while (remainder.Count > 0 && remainder[^1].IsZero) remainder.RemoveAt(remainder.Count - 1);
        }
        return (Normalize(quotient), [.. remainder]);
    }
    internal BigInteger[] Gcd(BigInteger[] left, BigInteger[] right)
    {
        while (right.Length > 0) (left, right) = (right, Div(left, right).Remainder);
        return left.Length == 0 ? [] : Mul(left, [NumberTheory.Inverse(left[^1], Prime)]);
    }
    internal BigInteger[] InverseMod(BigInteger[] value, BigInteger[] modulus)
    {
        BigInteger[] oldRemainder = modulus, remainder = value;
        BigInteger[] oldCoefficient = [], coefficient = [1];
        while (remainder.Length > 0)
        {
            var (quotient, nextRemainder) = Div(oldRemainder, remainder);
            (oldRemainder, remainder) = (remainder, nextRemainder);
            (oldCoefficient, coefficient) = (coefficient,
                Add(oldCoefficient, Neg(Mul(quotient, coefficient))));
        }
        if (oldRemainder.Length != 1)
            throw new DivideByZeroException("Polynomial is not invertible modulo torsion factor.");
        BigInteger[] result = Div(
            Mul(oldCoefficient, [NumberTheory.Inverse(oldRemainder[0], Prime)]),
            modulus).Remainder;
        BigInteger[] product = Mul(value, result);
        var (certificateQuotient, rest) = Div(product, modulus);
        if (!rest.SequenceEqual(new BigInteger[] { 1 }) ||
            !Add(Mul(certificateQuotient, modulus), rest).SequenceEqual(product))
            throw new ArithmeticException("Extended-Euclid inverse failed its Bézout certificate.");
        return result;
    }
    internal BigInteger[] PowerMod(BigInteger[] value, BigInteger exponent, BigInteger[] modulus)
    {
        if (exponent < 0) throw new ArgumentOutOfRangeException(nameof(exponent));
        BigInteger[] result = [1];
        while (exponent > 0)
        {
            if (!exponent.IsEven) result = Div(Mul(result, value), modulus).Remainder;
            value = Div(Mul(value, value), modulus).Remainder;
            exponent >>= 1;
        }
        return result;
    }
}

/// <summary>Odd division polynomials; even intermediate expressions retain one y.</summary>
internal sealed class DivisionPolynomials(BigInteger prime, BigInteger a, BigInteger b,
    bool referencePowers = false)
{
    private readonly PolynomialField _ring = new(prime);
    private readonly BigInteger _a = NumberTheory.Mod(a, prime), _b = NumberTheory.Mod(b, prime);
    private BigInteger CurveACube => referencePowers ? BigInteger.Pow(_a, 3) : (_a * _a) * _a;
    private readonly Dictionary<int, (BigInteger[] Coefficients, int YParity)> _cache = [];
    private BigInteger[] F => _ring.Normalize([_b, _a, 0, 1]);
    private (BigInteger[] Coefficients, int YParity) Product(
        (BigInteger[] Coefficients, int YParity) left,
        (BigInteger[] Coefficients, int YParity) right)
    {
        BigInteger[] coefficients = _ring.Mul(left.Coefficients, right.Coefficients);
        int parity = left.YParity + right.YParity;
        return parity == 2 ? (_ring.Mul(coefficients, F), 0) : (coefficients, parity);
    }
    private (BigInteger[] Coefficients, int YParity) Cube(
        (BigInteger[] Coefficients, int YParity) value) => Product(Product(value, value), value);
    private (BigInteger[] Coefficients, int YParity) Difference(
        (BigInteger[] Coefficients, int YParity) left,
        (BigInteger[] Coefficients, int YParity) right)
    {
        if (left.YParity != right.YParity)
            throw new ArithmeticException("Division-polynomial parity mismatch.");
        return (_ring.Add(left.Coefficients, _ring.Neg(right.Coefficients)), left.YParity);
    }
    private (BigInteger[] Coefficients, int YParity) Psi(int index)
    {
        if (_cache.TryGetValue(index, out var cached)) return cached;
        (BigInteger[] Coefficients, int YParity) result = index switch
        {
            0 => ([], 0),
            1 => ([1], 0),
            2 => ([2], 1),
            3 => (_ring.Normalize([-_a * _a, 12 * _b, 6 * _a, 0, 3]), 0),
            4 => (_ring.Mul([4], _ring.Normalize([
                -8 * _b * _b - CurveACube, -4 * _a * _b,
                -5 * _a * _a, 20 * _b, 5 * _a, 0, 1])), 1),
            _ => Recurrence(index)
        };
        _cache[index] = result;
        return result;
    }
    private (BigInteger[] Coefficients, int YParity) Recurrence(int index)
    {
        int m = index / 2;
        if ((index & 1) != 0)
        {
            var first = Product(Psi(m + 2), Cube(Psi(m)));
            var second = Product(Psi(m - 1), Cube(Psi(m + 1)));
            var answer = Difference(first, second);
            if (answer.YParity != 0) throw new ArithmeticException("Odd polynomial retained y.");
            return answer;
        }
        var left = Product(Psi(m + 2), Product(Psi(m - 1), Psi(m - 1)));
        var right = Product(Psi(m - 2), Product(Psi(m + 1), Psi(m + 1)));
        var numerator = Product(Psi(m), Difference(left, right));
        if (numerator.YParity != 0) throw new ArithmeticException("Even numerator retained y.");
        var divided = _ring.Div(numerator.Coefficients, F);
        if (divided.Remainder.Length != 0)
            throw new ArithmeticException("Division recurrence did not divide by y squared.");
        return (_ring.Mul(divided.Quotient, [NumberTheory.Inverse(2, prime)]), 1);
    }
    internal BigInteger[] Odd(int index)
    {
        if (index < 1 || index % 2 == 0 || prime <= 3)
            throw new ArgumentException("Expected an odd positive index and characteristic above three.");
        var answer = Psi(index);
        if (answer.YParity != 0) throw new ArithmeticException("Odd polynomial retained y.");
        return answer.Coefficients;
    }

    /// <summary>Odd psi using psi_n/(2y) at even indices; no polynomial division.</summary>
    internal BigInteger[] OddDivisionFree(int index)
    {
        if (index < 1 || index % 2 == 0 || prime <= 3)
            throw new ArgumentException("Expected an odd positive index and characteristic above three.");
        BigInteger[] psi2Squared = _ring.Mul([4], F);
        BigInteger[] psi2Fourth = _ring.Mul(psi2Squared, psi2Squared);
        Dictionary<int, BigInteger[]> memo = new()
        {
            [0] = [], [1] = [1], [2] = [1],
            [3] = _ring.Normalize([-_a * _a, 12 * _b, 6 * _a, 0, 3]),
            [4] = _ring.Mul([2], _ring.Normalize([
                -8 * _b * _b - CurveACube, -4 * _a * _b,
                -5 * _a * _a, 20 * _b, 5 * _a, 0, 1]))
        };
        BigInteger[] Cube(BigInteger[] value) => _ring.Mul(_ring.Mul(value, value), value);
        BigInteger[] PrePsi(int n)
        {
            if (memo.TryGetValue(n, out BigInteger[]? cached)) return cached;
            int m = n / 2;
            BigInteger[] result;
            if ((n & 1) != 0)
            {
                BigInteger[] left = _ring.Mul(PrePsi(m + 2), Cube(PrePsi(m)));
                BigInteger[] right = _ring.Mul(PrePsi(m - 1), Cube(PrePsi(m + 1)));
                if ((m & 1) != 0) right = _ring.Mul(right, psi2Fourth);
                else left = _ring.Mul(left, psi2Fourth);
                result = _ring.Add(left, _ring.Neg(right));
            }
            else
            {
                BigInteger[] left = _ring.Mul(_ring.Mul(PrePsi(m - 1), PrePsi(m - 1)), PrePsi(m + 2));
                BigInteger[] right = _ring.Mul(PrePsi(m - 2), _ring.Mul(PrePsi(m + 1), PrePsi(m + 1)));
                result = _ring.Mul(PrePsi(m), _ring.Add(left, _ring.Neg(right)));
            }
            memo[n] = result;
            return result;
        }
        return _ring.Normalize(PrePsi(index));
    }
}

internal readonly record struct TorsionElement(BigInteger[] Constant, BigInteger[] TimesY);
internal readonly record struct TorsionPoint(TorsionElement X, TorsionElement Y, TorsionElement Z);
internal sealed class TorsionSplitRequired(TorsionElement value) : Exception
{
    internal TorsionElement Value { get; } = value;
}

/// <summary>F_p[x,y] / (psi_l(x), y² - x³ - ax - b).</summary>
internal sealed class TorsionRing(BigInteger prime, BigInteger a, BigInteger b,
    BigInteger[] divisionPolynomial, BigInteger[]? yRoot = null)
{
    private sealed class ElementComparer : IEqualityComparer<TorsionElement>
    {
        public bool Equals(TorsionElement left, TorsionElement right) =>
            left.Constant.AsSpan().SequenceEqual(right.Constant) &&
            left.TimesY.AsSpan().SequenceEqual(right.TimesY);
        public int GetHashCode(TorsionElement value)
        {
            HashCode hash = new();
            hash.Add(value.Constant.Length);
            foreach (BigInteger coefficient in value.Constant) hash.Add(coefficient);
            hash.Add(value.TimesY.Length);
            foreach (BigInteger coefficient in value.TimesY) hash.Add(coefficient);
            return hash.ToHashCode();
        }
    }
    // Only successful, inverse-certified unit checks are cached, and the
    // cache belongs to one torsion factor. Every split child starts empty.
    private readonly HashSet<TorsionElement> _knownUnits = new(new ElementComparer());
    private readonly PolynomialField _polys = new(prime);
    private readonly BigInteger[] _modulus = new PolynomialField(prime).Mul(
        divisionPolynomial, [NumberTheory.Inverse(divisionPolynomial[^1], prime)]);
    private BigInteger[] _reverseInverse = [1];
    private const int FastReductionDegree = 96;

    internal BigInteger[] ReduceSchoolbook(BigInteger[] source)
    {
        int degree = _modulus.Length - 1;
        BigInteger[] values = _polys.Normalize(source);
        for (int index = values.Length - 1; index >= degree; index--)
        {
            BigInteger leading = values[index];
            if (leading.IsZero) continue;
            for (int offset = 0; offset < degree; offset++)
                values[index - degree + offset] = _polys.Mod(
                    values[index - degree + offset] - leading * _modulus[offset]);
        }
        return _polys.Normalize(values.Take(degree));
    }

    private BigInteger[] InverseReversedModulus(int length)
    {
        BigInteger[] inverse = _reverseInverse;
        BigInteger[] reversedModulus = [.. _modulus.Reverse()];
        while (inverse.Length < length)
        {
            int width = Math.Min(2 * inverse.Length, length);
            BigInteger[] product = _polys.Mul(reversedModulus.Take(width).ToArray(), inverse);
            BigInteger[] correction = Enumerable.Range(0, width).Select(index =>
                _polys.Mod((index == 0 ? 2 : 0) -
                    (index < product.Length ? product[index] : 0))).ToArray();
            BigInteger[] grown = _polys.Mul(inverse, correction);
            inverse = Enumerable.Range(0, width).Select(index =>
                index < grown.Length ? grown[index] : BigInteger.Zero).ToArray();
        }
        _reverseInverse = inverse;
        return inverse.Take(length).ToArray();
    }

    internal bool VerifyReverseInverse(int length)
    {
        if (length < 1) throw new ArgumentOutOfRangeException(nameof(length));
        int previousLength = _reverseInverse.Length;
        BigInteger[] inverse = InverseReversedModulus(length);
        BigInteger[] product = _polys.Mul([.. _modulus.Reverse()], inverse);
        return inverse.Length == length &&
            _reverseInverse.Length == Math.Max(previousLength, length) &&
            Enumerable.Range(0, length).All(index =>
            _polys.Mod(index < product.Length ? product[index] : 0) ==
                (index == 0 ? BigInteger.One : BigInteger.Zero));
    }

    private BigInteger[] ReduceFast(BigInteger[] source)
    {
        BigInteger[] values = _polys.Normalize(source);
        int degree = _modulus.Length - 1;
        if (values.Length <= degree) return values;
        int quotientLength = values.Length - degree;
        BigInteger[] reversedHigh = [.. values.TakeLast(quotientLength).Reverse()];
        BigInteger[] inverse = InverseReversedModulus(quotientLength);
        BigInteger[] reversedProduct = _polys.Mul(reversedHigh, inverse);
        BigInteger[] reversedQuotient = Enumerable.Range(0, quotientLength)
            .Select(index => index < reversedProduct.Length ? reversedProduct[index] : BigInteger.Zero)
            .ToArray();
        BigInteger[] quotient = [.. reversedQuotient.Reverse()];
        BigInteger[] product = _polys.Mul(quotient, _modulus);
        for (int index = degree; index < values.Length; index++)
            if (!_polys.Mod(values[index] -
                (index < product.Length ? product[index] : 0)).IsZero)
                throw new ArithmeticException("Fast quotient failed to cancel its leading cells.");
        return _polys.Normalize(Enumerable.Range(0, degree).Select(index =>
            values[index] - (index < product.Length ? product[index] : 0)));
    }

    internal BigInteger[] Reduce(BigInteger[] source) =>
        _modulus.Length - 1 >= FastReductionDegree ? ReduceFast(source) : ReduceSchoolbook(source);
    private BigInteger[] PAdd(BigInteger[] left, BigInteger[] right) => Reduce(_polys.Add(left, right));
    private BigInteger[] PMul(BigInteger[] left, BigInteger[] right) => Reduce(_polys.Mul(left, right));
    internal TorsionElement Zero => new([], []);
    internal TorsionElement One => new([1], []);
    internal TorsionElement X => new(Reduce([0, 1]), []);
    internal TorsionElement Y => yRoot is null ? new([], [1]) : new(Reduce(yRoot), []);
    private TorsionElement CurveA => new(Reduce([a]), []);
    private BigInteger[]? _f;
    private BigInteger[] F => _f ??= Reduce([b, a, 0, 1]);
    internal void VerifySquarefree()
    {
        BigInteger[] derivative = _polys.Normalize(
            Enumerable.Range(1, _modulus.Length - 1)
                .Select(index => index * _modulus[index]));
        try
        {
            _polys.InverseMod(derivative, _modulus);
        }
        catch (DivideByZeroException cause)
        {
            throw new ArithmeticException("Odd torsion polynomial is not separable.", cause);
        }
    }
    internal void VerifyOddTorsionYUnit()
    {
        try
        {
            _polys.InverseMod(F, _modulus);
        }
        catch (DivideByZeroException cause)
        {
            throw new ArithmeticException("Odd torsion polynomial meets a two-torsion root.", cause);
        }
    }
    private static bool SamePoly(BigInteger[] left, BigInteger[] right) => left.SequenceEqual(right);
    private static bool Same(TorsionElement left, TorsionElement right) =>
        SamePoly(left.Constant, right.Constant) && SamePoly(left.TimesY, right.TimesY);
    internal TorsionElement Project(TorsionElement value)
    {
        BigInteger[] constant = Reduce(value.Constant), timesY = Reduce(value.TimesY);
        return yRoot is null ? new(constant, timesY) :
            new(PAdd(constant, PMul(timesY, Reduce(yRoot))), []);
    }
    private BigInteger[] Norm(TorsionElement value) => PAdd(
        PMul(value.Constant, value.Constant),
        _polys.Neg(PMul(PMul(value.TimesY, value.TimesY), F)));
    private bool IsZero(TorsionElement value)
    {
        if (Same(value, Zero)) return true;
        if (_knownUnits.Contains(value)) return false;
        try
        {
            _polys.InverseMod(Norm(value), _modulus);
            // Snapshot the coefficients so a caller cannot mutate a hashed
            // array after its inverse certificate has been checked.
            _knownUnits.Add(new([.. value.Constant], [.. value.TimesY]));
            return false;
        }
        catch (DivideByZeroException)
        {
            throw new TorsionSplitRequired(value);
        }
    }
    internal TorsionRing[] Split(TorsionElement value)
    {
        BigInteger[] norm = Norm(value);
        BigInteger[] common = _polys.Gcd(norm, _modulus);
        if (SamePoly(common, [1]))
            throw new InvalidOperationException("A unit cannot request a component split.");
        if (!SamePoly(common, _modulus))
        {
            var (quotient, remainder) = _polys.Div(_modulus, common);
            if (remainder.Length != 0 ||
                !SamePoly(_polys.Mul(common, quotient), _modulus) ||
                _polys.Div(norm, common).Remainder.Length != 0)
                throw new ArithmeticException("GCD failed its factor certificates.");
            if (common.Length <= 1 || quotient.Length <= 1 ||
                _polys.Mod(common[^1]).IsZero || _polys.Mod(quotient[^1]).IsZero)
                throw new ArithmeticException("Polynomial split must lower both child degrees.");
            return [new(prime, a, b, common, yRoot), new(prime, a, b, quotient, yRoot)];
        }
        if (norm.Length != 0)
            throw new ArithmeticException("Zero-norm split lacks a polynomial certificate.");
        if (yRoot is not null)
            throw new ArithmeticException("Nonzero nilpotent in a linear torsion factor.");
        BigInteger[] yCommon = _polys.Gcd(value.TimesY, _modulus);
        if (!SamePoly(yCommon, [1]))
        {
            if (SamePoly(yCommon, _modulus))
                throw new ArithmeticException("Nonzero nilpotent in a quadratic torsion factor.");
            var (quotient, remainder) = _polys.Div(_modulus, yCommon);
            if (remainder.Length != 0 ||
                !SamePoly(_polys.Mul(yCommon, quotient), _modulus) ||
                _polys.Div(value.TimesY, yCommon).Remainder.Length != 0)
                throw new ArithmeticException("Y-coefficient GCD failed its factor certificates.");
            if (yCommon.Length <= 1 || quotient.Length <= 1 ||
                _polys.Mod(yCommon[^1]).IsZero || _polys.Mod(quotient[^1]).IsZero)
                throw new ArithmeticException("Polynomial split must lower both child degrees.");
            return [new(prime, a, b, yCommon), new(prime, a, b, quotient)];
        }
        BigInteger[] root = PMul(_polys.Neg(value.Constant),
            _polys.InverseMod(value.TimesY, _modulus));
        BigInteger[] opposite = _polys.Neg(root);
        if (SamePoly(root, opposite))
            throw new ArithmeticException("Repeated y root in an odd-torsion component.");
        if (!SamePoly(PMul(root, root), F))
            throw new ArithmeticException("Linear component violates curve equation.");
        return [new(prime, a, b, _modulus, root), new(prime, a, b, _modulus, opposite)];
    }
    internal TorsionElement Add(TorsionElement left, TorsionElement right) =>
        new(PAdd(left.Constant, right.Constant), PAdd(left.TimesY, right.TimesY));
    internal TorsionElement Neg(TorsionElement value) =>
        new(_polys.Neg(value.Constant), _polys.Neg(value.TimesY));
    internal TorsionElement Sub(TorsionElement left, TorsionElement right) => Add(left, Neg(right));
    internal TorsionElement Mul(TorsionElement left, TorsionElement right) => new(
        PAdd(PMul(left.Constant, right.Constant),
            PMul(PMul(left.TimesY, right.TimesY), F)),
        PAdd(PMul(left.Constant, right.TimesY), PMul(left.TimesY, right.Constant)));
    internal TorsionElement Scale(TorsionElement value, BigInteger scalar) =>
        Mul(value, new([_polys.Mod(scalar)], []));
    internal TorsionElement Power(TorsionElement value, BigInteger exponent)
    {
        if (exponent < 0) throw new ArgumentOutOfRangeException(nameof(exponent));
        TorsionElement result = One;
        while (exponent > 0)
        {
            if (!exponent.IsEven) result = Mul(result, value);
            value = Mul(value, value);
            exponent >>= 1;
        }
        return result;
    }

    private BigInteger[] PPower(BigInteger[] value, BigInteger exponent)
    {
        if (exponent < 0) throw new ArgumentOutOfRangeException(nameof(exponent));
        BigInteger[] result = [1];
        while (exponent > 0)
        {
            if (!exponent.IsEven) result = PMul(result, value);
            value = PMul(value, value);
            exponent >>= 1;
        }
        return result;
    }

    internal (TorsionPoint First, TorsionPoint Second) FrobeniusPoints(BigInteger field)
    {
        if (field.IsEven) throw new ArgumentException("Odd field characteristic required.");
        BigInteger[] xToP = PPower(X.Constant, field);
        BigInteger[] xToPSquared = PPower(xToP, field);
        BigInteger[] halfFactor = PPower(F, (field - 1) / 2);
        BigInteger[] secondFactor = PMul(halfFactor, PPower(halfFactor, field));
        TorsionElement yToP = Project(new([], halfFactor));
        TorsionElement yToPSquared = Project(new([], secondFactor));
        return (
            new(new(xToP, []), yToP, One),
            new(new(xToPSquared, []), yToPSquared, One));
    }
    internal TorsionPoint Infinity => new(Zero, One, Zero);
    internal TorsionPoint Double(TorsionPoint point)
    {
        var (x, y, z) = point;
        if (IsZero(z) || IsZero(y)) return Infinity;
        TorsionElement xx = Mul(x, x), yy = Mul(y, y), yyyy = Mul(yy, yy);
        TorsionElement s = Scale(Mul(x, yy), 4), z2 = Mul(z, z);
        TorsionElement m = Add(Scale(xx, 3), Mul(CurveA, Mul(z2, z2)));
        TorsionElement x3 = Sub(Mul(m, m), Scale(s, 2));
        TorsionElement y3 = Sub(Mul(m, Sub(s, x3)), Scale(yyyy, 8));
        return new(x3, y3, Scale(Mul(y, z), 2));
    }
    internal TorsionPoint AddPoints(TorsionPoint left, TorsionPoint right)
    {
        var (x1, y1, z1) = left;
        var (x2, y2, z2) = right;
        if (IsZero(z1)) return right;
        if (IsZero(z2)) return left;
        TorsionElement z1sq = Mul(z1, z1), z2sq = Mul(z2, z2);
        TorsionElement u1 = Mul(x1, z2sq), u2 = Mul(x2, z1sq);
        TorsionElement s1 = Mul(y1, Mul(z2, z2sq)), s2 = Mul(y2, Mul(z1, z1sq));
        TorsionElement h = Sub(u2, u1), r = Sub(s2, s1);
        if (IsZero(h)) return IsZero(r) ? Double(left) : Infinity;
        TorsionElement h2 = Mul(h, h), h3 = Mul(h, h2), u1h2 = Mul(u1, h2);
        TorsionElement x3 = Sub(Sub(Mul(r, r), h3), Scale(u1h2, 2));
        TorsionElement y3 = Sub(Mul(r, Sub(u1h2, x3)), Mul(s1, h3));
        return new(x3, y3, Mul(Mul(h, z1), z2));
    }
    internal TorsionPoint ScalePoint(TorsionPoint point, BigInteger scalar)
    {
        TorsionPoint result = Infinity;
        while (scalar > 0)
        {
            if (!scalar.IsEven) result = AddPoints(result, point);
            point = Double(point);
            scalar >>= 1;
        }
        return result;
    }
    internal bool SamePoint(TorsionPoint left, TorsionPoint right)
    {
        var (x1, y1, z1) = left;
        var (x2, y2, z2) = right;
        bool leftZero = IsZero(z1), rightZero = IsZero(z2);
        if (leftZero || rightZero) return leftZero && rightZero;
        TorsionElement z1sq = Mul(z1, z1), z2sq = Mul(z2, z2);
        if (!IsZero(Sub(Mul(x1, z2sq), Mul(x2, z1sq)))) return false;
        return IsZero(Sub(Mul(y1, Mul(z2, z2sq)), Mul(y2, Mul(z1, z1sq))));
    }
}

internal static class Schoof
{
    internal static bool SelfCheckPolynomialMultiplication()
    {
        foreach (BigInteger prime in new[] { new BigInteger(101), Curves.Field })
        {
            PolynomialField field = new(prime);
            foreach ((int leftLength, int rightLength) in new[]
                { (64, 64), (65, 66), (127, 131), (257, 257), (65, 130) })
            {
                BigInteger[] left = Enumerable.Range(0, leftLength)
                    .Select(i => field.Mod(i * i + 17 * i + 29)).ToArray();
                BigInteger[] right = Enumerable.Range(0, rightLength)
                    .Select(i => field.Mod(3 * i * i + 11 * i + 47)).ToArray();
                if (!field.Mul(left, right).SequenceEqual(field.MulReference(left, right)))
                    return false;
            }
        }
        return true;
    }
    internal static bool SelfCheckPolynomialDivision()
    {
        foreach (int prime in new[] { 5, 101, 1009 })
        {
            PolynomialField field = new(prime);
            for (int divisorLength = 1; divisorLength <= 5; divisorLength++)
                for (int dividendLength = 0; dividendLength <= 8; dividendLength++)
                    for (int seed = 0; seed < 4; seed++)
                    {
                        BigInteger[] divisor = Enumerable.Range(0, divisorLength - 1)
                            .Select(index => (BigInteger)((17 * index * index + 11 * seed + 3) % prime))
                            .Append(1 + (seed + 1) % (prime - 1) +
                                (seed % 3 - 1) * prime).ToArray();
                        BigInteger[] dividend = Enumerable.Range(0, dividendLength)
                            .Select(index => (BigInteger)(23 * index * index -
                                7 * seed * index + seed - 5)).ToArray();
                        BigInteger inverse = NumberTheory.Inverse(divisor[^1], prime);
                        if (inverse != BigInteger.ModPow(field.Mod(divisor[^1]),
                            prime - 2, prime))
                            return false;
                        var (quotient, remainder) = field.Div(dividend, divisor);
                        if (remainder.Length >= divisor.Length) return false;
                        BigInteger[] rebuilt = new BigInteger[Math.Max(dividend.Length,
                            Math.Max(remainder.Length, quotient.Length + divisor.Length - 1))];
                        for (int i = 0; i < remainder.Length; i++) rebuilt[i] += remainder[i];
                        for (int i = 0; i < quotient.Length; i++)
                            for (int j = 0; j < divisor.Length; j++)
                                rebuilt[i + j] += quotient[i] * divisor[j];
                        for (int i = 0; i < rebuilt.Length; i++)
                            if (!field.Mod(rebuilt[i] -
                                (i < dividend.Length ? dividend[i] : 0)).IsZero)
                                return false;
                    }
        }
        return true;
    }

    internal static bool SelfCheckPolynomialReduction()
    {
        const int field = 1009;
        BigInteger[] psi3 = new DivisionPolynomials(field, 2, 3).Odd(3);
        PolynomialField reference = new(field);
        TorsionRing ring = new(field, 2, 3, psi3);
        for (int length = 0; length <= 12; length++)
            for (int seed = 0; seed < 12; seed++)
            {
                BigInteger[] coefficients = Enumerable.Range(0, length)
                    .Select(index => (BigInteger)((index * index + 17 * seed * index -
                        23 * seed + 5) % field)).ToArray();
                if (!ring.Reduce(coefficients).SequenceEqual(
                    reference.Div(coefficients, psi3).Remainder))
                    return false;
            }
        BigInteger[] largeModulus = Enumerable.Range(0, 96)
            .Select(index => (BigInteger)((index * index + 29 * index + 17) % field))
            .Append(BigInteger.One).ToArray();
        TorsionRing largeRing = new(field, 2, 3, largeModulus);
        foreach (int width in new[] { 1, 2, 3, 17, 64, 96, 191, 105, 250 })
            if (!largeRing.VerifyReverseInverse(width)) return false;
        foreach (int length in new[] { 97, 191, 141, 192, 105, 250, 193 })
        {
            BigInteger[] coefficients = Enumerable.Range(0, length)
                .Select(index => (BigInteger)((31 * index * index - 17 * index + 97) % field))
                .ToArray();
            BigInteger[] fast = largeRing.Reduce(coefficients);
            if (!fast.SequenceEqual(largeRing.ReduceSchoolbook(coefficients)) ||
                !fast.SequenceEqual(reference.Div(coefficients, largeModulus).Remainder))
                return false;
        }
        return true;
    }

    internal static bool SelfCheckTorsionRepresentation()
    {
        const int field = 1009, x = 841, y = 163;
        BigInteger[] psi3 = new DivisionPolynomials(field, 2, 3).Odd(3);
        TorsionRing ring = new(field, 2, 3, psi3);
        TorsionElement left = new([1, 2, 3], [4, 5]);
        TorsionElement right = new([7, 0, 11], [9, 2]);

        static BigInteger EvaluatePolynomial(BigInteger[] coefficients)
        {
            BigInteger result = 0;
            for (int index = coefficients.Length - 1; index >= 0; index--)
                result = NumberTheory.Mod(result * x + coefficients[index], field);
            return result;
        }

        static BigInteger Evaluate(TorsionElement value) =>
            NumberTheory.Mod(EvaluatePolynomial(value.Constant) +
                y * EvaluatePolynomial(value.TimesY), field);

        return NumberTheory.Mod(y * y - (x * x * x + 2 * x + 3), field) == 0 &&
            EvaluatePolynomial(psi3) == 0 &&
            new WeierstrassCurve(field, 2, 3).Scale(new EcPoint(x, y), 3) is null &&
            Evaluate(ring.Mul(ring.Y, ring.Y)) ==
                NumberTheory.Mod(x * x * x + 2 * x + 3, field) &&
            Evaluate(ring.Mul(left, right)) ==
                NumberTheory.Mod(Evaluate(left) * Evaluate(right), field) &&
            Evaluate(ring.Power(left, 13)) == BigInteger.ModPow(Evaluate(left), 13, field);
    }

    internal static bool SelfCheckFrobeniusCoordinates()
    {
        static bool MatchesPairPower(TorsionRing ring, BigInteger field)
        {
            var (first, second) = ring.FrobeniusPoints(field);
            TorsionPoint referenceFirst = new(
                ring.Power(ring.X, field), ring.Power(ring.Y, field), ring.One);
            TorsionPoint referenceSecond = new(
                ring.Power(referenceFirst.X, field),
                ring.Power(referenceFirst.Y, field), ring.One);
            return ring.SamePoint(first, referenceFirst) &&
                ring.SamePoint(second, referenceSecond);
        }

        foreach (int ell in new[] { 3, 5, 7 })
            if (!MatchesPairPower(new(Curves.Field, Curves.Weierstrass.A,
                Curves.Weierstrass.B,
                new DivisionPolynomials(Curves.Field, Curves.Weierstrass.A,
                    Curves.Weierstrass.B).Odd(ell)), Curves.Field))
                return false;
        return MatchesPairPower(new(1009, 2, 3, [-841, 1], [163]), 1009);
    }

    internal static bool SelfCheckSmallFields()
    {
        foreach (int field in new[] { 5, 7, 11, 13, 17, 19 })
            for (int a = 0; a < field; a++)
                for (int b = 0; b < field; b++)
                {
                    if ((4 * a * a * a + 27 * b * b) % field == 0) continue;
                    bool hasRationalTwoTorsion = Enumerable.Range(0, field)
                        .Any(x => NumberTheory.Mod(x * x * x + a * x + b, field) == 0);
                    if (TraceModPrime(a, b, field, 2) !=
                        (hasRationalTwoTorsion ? 0 : 1)) return false;
                }
        foreach (int field in new[] { 5, 7, 11, 13, 17, 19, 23, 31 })
            for (int a = 0; a < 3; a++)
                for (int b = 0; b < 3; b++)
                {
                    if ((4 * a * a * a + 27 * b * b) % field == 0) continue;
                    int exact = 1;
                    for (int x = 0; x < field; x++)
                        for (int y = 0; y < field; y++)
                            if (NumberTheory.Mod(y * y - (x * x * x + a * x + b), field) == 0)
                                exact++;
                    if (Count(a, b, field).Order != exact) return false;
                }
        return true;
    }

    private static int NextPrime(int value)
    {
        int candidate = value + 1;
        while (!Arithmetic.IsProbablePrime(candidate)) candidate++;
        return candidate;
    }
    internal static bool SelfCheckComponentSplit()
    {
        const int field = 59, a = 2, b = 2, ell = 5;
        TorsionRing ring = new(field, a, b, new DivisionPolynomials(field, a, b).Odd(ell));
        try
        {
            TraceOnComponentWithoutSplit(ring, field, ell);
            return false;
        }
        catch (TorsionSplitRequired split)
        {
            TorsionRing[] components = ring.Split(split.Value);
            TorsionRing quadratic = new(11, 2, 2, [10, 1]);
            TorsionRing[] signs = quadratic.Split(new([7], [1]));
            int[] evaluations = signs.Select(component =>
                (int)component.Project(new([7], [1])).Constant.FirstOrDefault()).ToArray();
            return components.Length == 2 &&
                components.All(component => TraceOnComponent(component, field, ell) == 1) &&
                signs.Length == 2 && evaluations.Order().SequenceEqual(new[] { 0, 3 });
        }
    }
    /// <summary>
    /// Manual residue core for a validated smooth prime-field curve and a
    /// prime auxiliary distinct from the characteristic. Controller selectors
    /// establish this domain once; TraceResidue validates standalone calls.
    /// </summary>
    internal static int TraceModPrime(BigInteger a, BigInteger b, BigInteger field, int ell)
    {
        if (ell == 2)
        {
            PolynomialField polys = new(field);
            BigInteger[] cubic = polys.Normalize([b, a, 0, 1]);
            BigInteger[] xp = polys.PowerMod([0, 1], field, cubic);
            return polys.Gcd(cubic, polys.Add(xp, polys.Neg([0, 1]))).Length > 1 ? 0 : 1;
        }
        TorsionRing ring = new(field, a, b, new DivisionPolynomials(field, a, b).Odd(ell));
        ring.VerifySquarefree();
        ring.VerifyOddTorsionYUnit();
        return TraceOnComponent(ring, field, ell);
    }

    internal static int TraceResidue(BigInteger a, BigInteger b, BigInteger field, int ell)
    {
        if (field < 5 || !Arithmetic.IsProbablePrime(field))
            throw new ArgumentException("Field must be prime and at least five.");
        if (NumberTheory.Mod(4 * BigInteger.Pow(a, 3) + 27 * BigInteger.Pow(b, 2), field) == 0)
            throw new ArgumentException("Curve must be nonsingular.");
        if (ell < 2 || !Arithmetic.IsProbablePrime(ell) || field == ell)
            throw new ArgumentException("Auxiliary modulus must be prime and distinct from the field.");
        return TraceModPrime(a, b, field, ell);
    }

    internal static bool SelfCheckPublishedBaseResidues(bool full = false,
        Action<int, int>? progress = null)
    {
        BigInteger expectedTrace = Curves.Field + 1 - Curves.CurveOrder;
        int[] primes = full
            ? [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59]
            : [2, 3, 5, 7, 11, 13, 17, 19, 23];
        foreach (int ell in primes)
        {
            int residue = TraceModPrime(Curves.Weierstrass.A,
                Curves.Weierstrass.B, Curves.Field, ell);
            progress?.Invoke(ell, residue);
            if (residue != (int)NumberTheory.Mod(expectedTrace, ell))
                return false;
        }
        return true;
    }
    internal static bool SelfCheckPublishedPsi5Certificate()
    {
        BigInteger[] expected =
        [
            BigInteger.Parse("90033186670036954751298830377"),
            BigInteger.Parse("233970423110651236017486899728757701973"),
            BigInteger.Parse("112068689752631556297762310"),
            BigInteger.Parse("233970423115423624432915291907331914413"),
            BigInteger.Parse("13014759666539222155795"),
            BigInteger.Parse("233970423115425145453393985593261037437"),
            BigInteger.Parse("227093403121869060"),
            BigInteger.Parse("233970423115425145524319777523470267693"),
            BigInteger.Parse("233970423115425145524320033881519294828"),
            new BigInteger(4286143880),
            BigInteger.Parse("233970423115425145524320034830156124771"),
            BigInteger.Zero,
            new BigInteger(5)
        ];
        return new DivisionPolynomials(Curves.Field, Curves.Weierstrass.A,
            Curves.Weierstrass.B).Odd(5).SequenceEqual(expected);
    }
    private static int TraceOnComponent(TorsionRing ring, BigInteger field, int ell)
    {
        try
        {
            return TraceOnComponentWithoutSplit(ring, field, ell);
        }
        catch (TorsionSplitRequired split)
        {
            int[] residues = ring.Split(split.Value)
                .Select(child => TraceOnComponent(child, field, ell)).Distinct().ToArray();
            if (residues.Length != 1)
                throw new ArithmeticException(
                    $"Trace modulo {ell} disagrees across torsion components: " +
                    string.Join(",", residues));
            return residues[0];
        }
    }
    private static int TraceOnComponentWithoutSplit(TorsionRing ring, BigInteger field, int ell)
    {
        TorsionPoint point = new(ring.X, ring.Y, ring.One);
        var (frobenius, twice) = ring.FrobeniusPoints(field);
        TorsionPoint target = ring.AddPoints(twice, ring.ScalePoint(point, field % ell));
        List<int> matches = [];
        TorsionPoint candidate = ring.Infinity;
        for (int trace = 0; trace < ell; trace++)
        {
            if (ring.SamePoint(target, candidate)) matches.Add(trace);
            if (trace + 1 < ell) candidate = ring.AddPoints(candidate, frobenius);
        }
        if (matches.Count != 1) throw new ArithmeticException(
            $"Trace modulo {ell} is ambiguous: {string.Join(",", matches)}.");
        return matches[0];
    }
    private static SchoofCount CountWithResidues(BigInteger a, BigInteger b, BigInteger field,
        Func<BigInteger, BigInteger, BigInteger, int, int> traceResidue,
        Action<int, int>? progress = null, bool elementaryBound = false,
        bool oddPrimesOnly = false, bool manualArithmetic = false)
    {
        if (field < 5 || !(manualArithmetic
                ? Arithmetic.IsProbablePrime(field, manual: true)
                : Arithmetic.IsProbablePrime(field)))
            throw new ArgumentException("Field must be prime and at least five.");
        BigInteger rawDiscriminant = manualArithmetic
            ? 4 * ((a * a) * a) + 27 * (b * b)
            : 4 * BigInteger.Pow(a, 3) + 27 * BigInteger.Pow(b, 2);
        if (NumberTheory.Mod(rawDiscriminant, field) == 0)
            throw new ArgumentException("Curve must be nonsingular.");
        BigInteger bound = elementaryBound ? field : 2 * OrderCertificates.IntegerSqrt(field) + 2;
        int[]? prefix = oddPrimesOnly ? SchoofPrimes.SelectOdd(field, bound) : null;
        Func<int, int> findNextPrime = manualArithmetic ? SchoofPrimes.NextPrime : NextPrime;
        BigInteger modulus = 1, trace = 0;
        int prime = 2;
        List<(int Prime, int Residue)> residues = [];
        while (modulus <= 2 * bound)
        {
            if (prefix is not null) prime = prefix[residues.Count];
            if (prime == field) { prime = findNextPrime(prime); continue; }
            int residue = traceResidue(a, b, field, prime);
            if (residue < 0 || residue >= prime)
                throw new ArithmeticException(
                    $"Invalid trace residue modulo {prime}: {residue}.");
            progress?.Invoke(prime, residue);
            residues.Add((prime, residue));
            trace = NumberTheory.Mod(trace + modulus *
                NumberTheory.Mod((residue - trace) * NumberTheory.Inverse(modulus, prime), prime),
                modulus * prime);
            modulus *= prime;
            if (prefix is null) prime = findNextPrime(prime);
        }
        if (trace > bound) trace -= modulus;
        if (BigInteger.Abs(trace) > (elementaryBound
                ? field : 2 * OrderCertificates.IntegerSqrt(field) + 1))
            throw new ArithmeticException("CRT trace violates the selected bound.");
        return new(field, a, b, field + 1 - trace, trace, modulus, [.. residues]);
    }

    internal static SchoofCount Count(BigInteger a, BigInteger b, BigInteger field,
        Action<int, int>? progress = null, bool manual = false) =>
        CountWithResidues(a, b, field, TraceModPrime, progress, manualArithmetic: manual);

    internal static SchoofCount CountElementary(BigInteger a, BigInteger b, BigInteger field,
        Action<int, int>? progress = null, bool manual = false) =>
        CountWithResidues(a, b, field, TraceModPrime, progress, elementaryBound: true,
            manualArithmetic: manual);

    internal static SchoofCount CountOdd(BigInteger a, BigInteger b, BigInteger field,
        Action<int, int>? progress = null, bool manual = false) =>
        CountWithResidues(a, b, field, TraceModPrime, progress, oddPrimesOnly: true,
            manualArithmetic: manual);

    internal static SchoofCount CountWithLevelThreeElkies(
        BigInteger a, BigInteger b, BigInteger field) =>
        CountWithResidues(a, b, field, (curveA, curveB, prime, ell) =>
            ell == 3
                ? SeaSmallPrime.ElkiesTraceResidue3(curveA, curveB, prime) ??
                    TraceModPrime(curveA, curveB, prime, ell)
                : TraceModPrime(curveA, curveB, prime, ell));
}
