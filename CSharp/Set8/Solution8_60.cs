using System.Numerics;
using System.Security.Cryptography;

namespace Cryptopals.Set8;

internal sealed record TwistResult(BigInteger TwistOrder, BigInteger[] PartialCandidates,
    BigInteger[] RecoveredClass, BigInteger Recovered, BigInteger ActualSecret, BigInteger PublicU);

internal sealed class XOnlyVictim(BigInteger secret, bool manualMac = false)
{
    internal bool ManualMac => manualMac;
    internal byte[] Exchange(BigInteger peerU) =>
        Protocol.Mac(Protocol.Encode(Curves.Ladder(peerU, secret), manualMac), manualMac);
}

internal readonly record struct JacobianPoint(BigInteger X, BigInteger Y, BigInteger Z);

internal static class Solution8_60
{
    private static readonly BigInteger Secret = BigInteger.Parse("21483256643308447154063720556140949517");
    private static readonly BigInteger TwistOrder = 2 * Curves.Field + 2 - Curves.CurveOrder;
    private static readonly int[] Factors = NumberTheory.SmallPrimeFactors(TwistOrder, (1 << 24) - 1)
        .Where(value => value > 2).ToArray();
    internal static readonly BigInteger AttackModulus = Factors.Aggregate(BigInteger.One, (value, factor) => value * factor);
    private static readonly BigInteger Nonresidue = FindNonresidue();
    private static readonly BigInteger InverseNonresidue = NumberTheory.Inverse(Nonresidue, Curves.Field);
    private static readonly WeierstrassCurve TwistCurve = new(Curves.Field,
        NumberTheory.Mod(Curves.Weierstrass.A * Nonresidue * Nonresidue, Curves.Field),
        NumberTheory.Mod(Curves.Weierstrass.B * BigInteger.Pow(Nonresidue, 3), Curves.Field));
    private static TwistResult? resultCache;

    private static BigInteger FindNonresidue()
    {
        for (BigInteger candidate = 2; ; candidate++)
            if (Curves.Legendre(candidate, Curves.Field) == -1) return candidate;
    }

    private static BigInteger ExactCoordinate(BigInteger order, int start = 2)
    {
        if (order <= 1 || TwistOrder % order != 0)
            throw new ArgumentOutOfRangeException(nameof(order),
                "Order must be a nontrivial divisor of the twist order.");
        int[] factors = NumberTheory.SmallPrimeFactors(order, (1 << 24) - 1);
        BigInteger unfactored = order;
        foreach (int factor in factors)
            while (unfactored % factor == 0) unfactored /= factor;
        if (unfactored != 1)
            throw new ArgumentException(
                "Exact-order verification requires complete prime factors.", nameof(order));
        for (BigInteger offset = 0; offset < Curves.Field; offset++)
        {
            BigInteger u = NumberTheory.Mod(start + offset, Curves.Field);
            if (u.IsZero || Curves.IsCurveCoordinate(u)) continue;
            BigInteger projected = Curves.Ladder(u, TwistOrder / order);
            if (projected != 0 && Curves.Ladder(projected, order) == 0 &&
                factors.All(factor => Curves.Ladder(projected, order / factor) != 0))
                return projected;
        }
        throw new ArithmeticException("No exact-order twist coordinate exists in the field.");
    }

    private static byte[] Tag(BigInteger shared, bool manualMac = false) =>
        Protocol.Mac(Protocol.Encode(shared, manualMac), manualMac);

    private static EcPoint TwistPoint(BigInteger u)
    {
        if (Curves.IsCurveCoordinate(u)) throw new ArgumentException("Coordinate lies on base curve.");
        BigInteger x = NumberTheory.Mod(Nonresidue * (u + 178), Curves.Field);
        return TwistCurve.PointFromX(x)
            ?? throw new ArithmeticException("Twist coordinate has no lift.");
    }

    private static BigInteger Mod(BigInteger value) => NumberTheory.Mod(value, Curves.Field);

    private static JacobianPoint Double(JacobianPoint point, BigInteger curveA)
    {
        if (point.Z.IsZero || point.Y.IsZero) return default;
        BigInteger xx = Mod(point.X * point.X);
        BigInteger yy = Mod(point.Y * point.Y);
        BigInteger yyyy = Mod(yy * yy);
        BigInteger s = Mod(4 * point.X * yy);
        BigInteger zz = Mod(point.Z * point.Z);
        BigInteger m = Mod(3 * xx + curveA * Mod(zz * zz));
        BigInteger x = Mod(m * m - 2 * s);
        return new(x, Mod(m * (s - x) - 8 * yyyy), Mod(2 * point.Y * point.Z));
    }

    private static JacobianPoint AddFixed(JacobianPoint left, EcPoint right, BigInteger curveA)
    {
        if (left.Z.IsZero) return new(right.X, right.Y, BigInteger.One);
        BigInteger zz = Mod(left.Z * left.Z);
        BigInteger u = Mod(right.X * zz);
        BigInteger s = Mod(right.Y * left.Z * zz);
        BigInteger h = Mod(u - left.X);
        BigInteger r = Mod(s - left.Y);
        if (h.IsZero) return r.IsZero ? Double(left, curveA) : default;
        BigInteger hh = Mod(h * h);
        BigInteger hhh = Mod(h * hh);
        BigInteger v = Mod(left.X * hh);
        BigInteger x = Mod(r * r - hhh - 2 * v);
        return new(x, Mod(r * (v - x) - left.Y * hhh), Mod(left.Z * h));
    }

    private static EcPoint?[] BatchAffine(JacobianPoint[] points)
    {
        BigInteger[] prefix = new BigInteger[points.Length];
        BigInteger product = BigInteger.One;
        for (int index = 0; index < points.Length; index++)
        {
            prefix[index] = product;
            if (!points[index].Z.IsZero) product = Mod(product * points[index].Z);
        }
        BigInteger inverse = NumberTheory.Inverse(product, Curves.Field);
        EcPoint?[] affine = new EcPoint?[points.Length];
        for (int index = points.Length - 1; index >= 0; index--)
        {
            JacobianPoint point = points[index];
            if (point.Z.IsZero) continue;
            BigInteger zInverse = Mod(inverse * prefix[index]);
            inverse = Mod(inverse * point.Z);
            BigInteger square = Mod(zInverse * zInverse);
            affine[index] = new EcPoint(Mod(point.X * square), Mod(point.Y * square * zInverse));
        }
        return affine;
    }

    private static int RecoverUnsignedResidue(XOnlyVictim victim, BigInteger u, int order)
    {
        byte[] expected = victim.Exchange(u);
        EcPoint generator = TwistPoint(u);
        JacobianPoint current = default;
        const int batchSize = 4096;
        int last = order / 2;
        for (int start = 0; start <= last; start += batchSize)
        {
            int size = Math.Min(batchSize, last - start + 1);
            JacobianPoint[] points = new JacobianPoint[size];
            BigInteger[] prefix = new BigInteger[size];
            BigInteger product = BigInteger.One;
            for (int index = 0; index < size; index++)
            {
                points[index] = current;
                prefix[index] = product;
                if (!current.Z.IsZero) product = Mod(product * current.Z);
                current = AddFixed(current, generator, TwistCurve.A);
            }
            BigInteger inverse = NumberTheory.Inverse(product, Curves.Field);
            BigInteger[] shared = new BigInteger[size];
            for (int index = size - 1; index >= 0; index--)
            {
                BigInteger z = points[index].Z;
                if (z.IsZero) continue;
                BigInteger zInverse = Mod(inverse * prefix[index]);
                inverse = Mod(inverse * z);
                BigInteger x = Mod(points[index].X * zInverse * zInverse);
                shared[index] = Mod(x * InverseNonresidue - 178);
            }
            for (int index = 0; index < size; index++)
                if (CryptographicOperations.FixedTimeEquals(expected, Tag(shared[index], victim.ManualMac)))
                {
                    int residue = start + index;
                    if (Curves.Ladder(u, residue) != shared[index])
                        throw new ArithmeticException("Twist group and ladder disagree.");
                    return residue;
                }
        }
        throw new InvalidOperationException("Twist oracle did not reveal an unsigned residue.");
    }

    internal static bool ManualMacFixture()
    {
        try { ExactCoordinate(0); return false; }
        catch (ArgumentOutOfRangeException) { }
        try { ExactCoordinate(TwistOrder + 1); return false; }
        catch (ArgumentOutOfRangeException) { }
        try { ExactCoordinate(TwistOrder / AttackModulus); return false; }
        catch (ArgumentException) { }
        if (ExactCoordinate(AttackModulus, 1000).IsZero) return false;
        BigInteger u = ExactCoordinate(11);
        foreach (int scalar in new[] { 1, 5, 7, 11, 20 })
        {
            XOnlyVictim reference = new(scalar);
            XOnlyVictim manual = new(scalar, manualMac: true);
            int expected = Math.Min(scalar % 11, (11 - scalar % 11) % 11);
            if (!reference.Exchange(u).SequenceEqual(manual.Exchange(u)) ||
                RecoverUnsignedResidue(reference, u, 11) != expected ||
                RecoverUnsignedResidue(manual, u, 11) != expected)
                return false;
        }
        return true;
    }

    private static BigInteger EcKangaroo(EcPoint @base, EcPoint target, BigInteger upper)
    {
        const int jumpBits = 23;
        BigInteger[] jumps = Enumerable.Range(0, jumpBits)
            .Select(index => BigInteger.One << index).ToArray();
        EcPoint?[] jumpPoints = jumps.Select(jump => Curves.Weierstrass.Scale(@base, jump)).ToArray();
        int tameSteps = ((1 << jumpBits) - 1) / jumpBits;
        BigInteger tameDistance = 0;
        EcPoint? tame = Curves.Weierstrass.Scale(@base, upper);
        for (int index = 0; index < tameSteps; index++)
        {
            int partition = tame is null ? 0 : (int)(tame.Value.X % jumpBits);
            tameDistance += jumps[partition];
            tame = Curves.Weierstrass.Add(tame, jumpPoints[partition], false);
        }

        BigInteger wildDistance = 0, limit = upper + tameDistance;
        int wildSteps = 0;
        EcPoint? wild = target;
        while (wildDistance <= limit && wildSteps < 4 * tameSteps)
        {
            int partition = wild is null ? 0 : (int)(wild.Value.X % jumpBits);
            wildSteps++;
            wildDistance += jumps[partition];
            wild = Curves.Weierstrass.Add(wild, jumpPoints[partition], false);
            if (wild != tame) continue;
            BigInteger result = upper + tameDistance - wildDistance;
            if (result >= 0 && result <= upper && Curves.Weierstrass.Scale(@base, result) == target)
                return result;
            break;
        }
        throw new InvalidOperationException("Elliptic kangaroo escaped; change the walk parameters.");
    }

    private static EcLogKey LogKey(EcPoint? point) => point is null
        ? new(true, 0, 0)
        : new(false, point.Value.X, point.Value.Y);

    private static BigInteger EcBabyStepGiantStep(EcPoint @base, EcPoint target, BigInteger upper)
    {
        if (upper < 0) throw new ArgumentOutOfRangeException(nameof(upper));
        int width = checked((int)(OrderCertificates.IntegerSqrt(upper) + 1));
        const int batchSize = 4096;
        Dictionary<EcLogKey, int> babies = new(width);
        JacobianPoint current = default;
        for (int start = 0; start < width; start += batchSize)
        {
            int size = Math.Min(batchSize, width - start);
            JacobianPoint[] points = new JacobianPoint[size];
            for (int index = 0; index < size; index++)
            {
                points[index] = current;
                current = AddFixed(current, @base, Curves.Weierstrass.A);
            }
            EcPoint?[] affine = BatchAffine(points);
            for (int index = 0; index < size; index++)
            {
                if (babies.TryAdd(LogKey(affine[index]), start + index)) continue;
                if (babies.TryGetValue(LogKey(target), out int direct) &&
                    Curves.Weierstrass.Scale(@base, direct, false) == target)
                    return direct;
                throw new InvalidOperationException("Target is outside the generated subgroup.");
            }
        }

        EcPoint? stride = Curves.Weierstrass.Negate(Curves.Weierstrass.Scale(@base, width, false));
        current = new(target.X, target.Y, BigInteger.One);
        for (int start = 0; start < width; start += batchSize)
        {
            int size = Math.Min(batchSize, width - start);
            JacobianPoint[] points = new JacobianPoint[size];
            for (int index = 0; index < size; index++)
            {
                points[index] = current;
                if (stride is not null)
                    current = AddFixed(current, stride.Value, Curves.Weierstrass.A);
            }
            EcPoint?[] affine = BatchAffine(points);
            for (int index = 0; index < size; index++)
            {
                if (!babies.TryGetValue(LogKey(affine[index]), out int babyExponent)) continue;
                BigInteger candidate = (BigInteger)(start + index) * width + babyExponent;
                if (candidate <= upper && Curves.Weierstrass.Scale(@base, candidate, false) == target)
                    return candidate;
            }
        }
        throw new InvalidOperationException("Target is outside the stated interval.");
    }

    private static bool BoundedLogFixtures()
    {
        EcPoint stride = Curves.Weierstrass.Scale(Curves.BasePoint, 7)!.Value;
        EcPoint target = Curves.Weierstrass.Scale(Curves.BasePoint, 35)!.Value;
        EcPoint orderTwo = Curves.Weierstrass.PointFromX(178)!.Value;
        const int wideExponent = 3 * 5001 + 17;
        EcPoint wideTarget = Curves.Weierstrass.Scale(stride, wideExponent)!.Value;
        return EcBabyStepGiantStep(stride, target, 13) == 5 &&
            EcBabyStepGiantStep(orderTwo, orderTwo, 20) == 1 &&
            EcBabyStepGiantStep(stride, wideTarget, 25_000_000) == wideExponent;
    }

    private static BigInteger CompleteWithKangaroo(
        BigInteger publicU, IReadOnlyList<BigInteger> residues)
    {
        EcPoint publicPoint = Curves.Weierstrass.PointFromX(
            NumberTheory.Mod(publicU + 178, Curves.Field))
            ?? throw new ArithmeticException("Base-subgroup public coordinate is off curve.");
        EcPoint reducedBase = Curves.Weierstrass.Scale(Curves.BasePoint, AttackModulus)!.Value;
        foreach (EcPoint lift in new[] { publicPoint, Curves.Weierstrass.Negate(publicPoint)!.Value })
        {
            foreach (BigInteger residue in residues)
            {
                EcPoint? residuePoint = Curves.Weierstrass.Scale(Curves.BasePoint, residue);
                EcPoint? target = Curves.Weierstrass.Add(lift, Curves.Weierstrass.Negate(residuePoint));
                if (target is null)
                {
                    if (Curves.Ladder(4, residue) == publicU) return residue;
                    continue;
                }
                if (target.Value == reducedBase)
                {
                    BigInteger oneStep = residue + AttackModulus;
                    if (Curves.Ladder(4, oneStep) == publicU) return oneStep;
                }
                BigInteger upper = (Curves.BaseOrder - 1 - residue) / AttackModulus;
                try
                {
                    BigInteger quotient = EcKangaroo(reducedBase, target.Value, upper);
                    BigInteger candidate = residue + quotient * AttackModulus;
                    if (Curves.Ladder(4, candidate) == publicU) return candidate;
                }
                catch (InvalidOperationException)
                {
                    // The complete bounded search below handles an escaped walk.
                }
                try
                {
                    BigInteger quotient = EcBabyStepGiantStep(reducedBase, target.Value, upper);
                    BigInteger candidate = residue + quotient * AttackModulus;
                    if (Curves.Ladder(4, candidate) == publicU) return candidate;
                }
                catch (InvalidOperationException)
                {
                    // Another lift or signed residue may still fit the interval.
                }
            }
        }
        throw new InvalidOperationException("Neither signed residue completed to the public key.");
    }

    public static TwistResult Solve(BigInteger? scalar = null)
    {
        if (scalar is null && resultCache is not null) return resultCache;
        BigInteger secret = scalar ?? Secret;
        if (secret < 1 || secret >= Curves.BaseOrder)
            throw new ArgumentOutOfRangeException(nameof(scalar), "Secret must be a base-subgroup scalar.");
        XOnlyVictim victim = new(secret);
        int[] unsigned = new int[Factors.Length];
        for (int index = 0; index < Factors.Length; index++)
        {
            BigInteger u = ExactCoordinate(Factors[index]);
            unsigned[index] = RecoverUnsignedResidue(victim, u, Factors[index]);
            if (!CryptographicOperations.FixedTimeEquals(
                    victim.Exchange(u), Tag(Curves.Ladder(u, unsigned[index]), victim.ManualMac)))
                throw new InvalidOperationException("Twist transcript failed.");
        }
        HashSet<BigInteger> candidates = [];
        for (int mask = 0; mask < 1 << Factors.Length; mask++)
        {
            BigInteger[] residues = new BigInteger[Factors.Length];
            for (int index = 0; index < Factors.Length; index++)
                residues[index] = (mask >> index & 1) != 0
                    ? unsigned[index]
                    : Factors[index] - unsigned[index];
            candidates.Add(NumberTheory.Crt(residues, Factors.Select(value => (BigInteger)value).ToArray()).Value);
        }
        BigInteger combined = ExactCoordinate(AttackModulus, 1000);
        byte[] expected = victim.Exchange(combined);
        BigInteger[] partial = candidates.Where(value =>
            CryptographicOperations.FixedTimeEquals(expected,
                Tag(Curves.Ladder(combined, value), victim.ManualMac))).Order().ToArray();
        if (!((partial.Length == 1 && partial[0].IsZero) ||
              (partial.Length == 2 && partial[0] + partial[1] == AttackModulus)))
            throw new InvalidOperationException("Global sign narrowing failed.");
        BigInteger publicU = Curves.Ladder(4, secret);
        BigInteger representative = CompleteWithKangaroo(publicU, partial);
        BigInteger[] recoveredClass = [BigInteger.Min(representative, Curves.BaseOrder - representative),
            BigInteger.Max(representative, Curves.BaseOrder - representative)];
        BigInteger[] survivors = recoveredClass.Where(value =>
            CryptographicOperations.FixedTimeEquals(expected,
                Tag(Curves.Ladder(combined, value), victim.ManualMac))).ToArray();
        if (survivors.Length != 1)
            throw new ArithmeticException("Base and twist transcripts did not identify one scalar.");
        TwistResult result = new(TwistOrder, partial, recoveredClass, survivors[0], secret, publicU);
        if (scalar is null) resultCache = result;
        return result;
    }

    public static bool Challenge60()
    {
        TwistResult result = Solve();
        BigInteger publishedOffCurveU = BigInteger.Parse("76600469441198017145391791613091732004");
        return result.TwistOrder + Curves.CurveOrder == 2 * Curves.Field + 2 &&
            Curves.Ladder(4, Curves.BaseOrder) == 0 && result.Recovered == result.ActualSecret &&
            !Curves.IsCurveCoordinate(publishedOffCurveU) && Curves.Ladder(publishedOffCurveU, 11) == 0 &&
            result.RecoveredClass.All(value => Curves.Ladder(4, value) == result.PublicU) &&
            BoundedLogFixtures();
    }
}
