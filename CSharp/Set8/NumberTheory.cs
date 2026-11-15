using System.Numerics;

namespace Cryptopals.Set8;

internal static class NumberTheory
{
    public static BigInteger PowModManual(BigInteger value, BigInteger exponent, BigInteger modulus)
    {
        if (exponent < 0 || modulus <= 0) throw new ArgumentException("Invalid modular power.");
        BigInteger result = BigInteger.One % modulus;
        value = Mod(value, modulus);
        while (exponent > 0)
        {
            if (!exponent.IsEven) result = result * value % modulus;
            value = value * value % modulus;
            exponent >>= 1;
        }
        return result;
    }

    public static BigInteger Mod(BigInteger value, BigInteger modulus)
    {
        BigInteger result = value % modulus;
        return result.Sign < 0 ? result + modulus : result;
    }

    public static BigInteger Inverse(BigInteger value, BigInteger modulus)
    {
        if (modulus <= 1) throw new ArgumentException("Modulus must exceed one.");
        BigInteger oldR = Mod(value, modulus), r = modulus, oldS = 1, s = 0;
        while (r != 0)
        {
            BigInteger quotient = oldR / r;
            (oldR, r) = (r, oldR - quotient * r);
            (oldS, s) = (s, oldS - quotient * s);
        }
        if (oldR != 1) throw new ArgumentException("Value is not invertible.");
        return Mod(oldS, modulus);
    }

    public static BigInteger GcdManual(BigInteger left, BigInteger right)
    {
        left = BigInteger.Abs(left);
        right = BigInteger.Abs(right);
        while (right != 0) (left, right) = (right, left % right);
        return left;
    }

    public static (BigInteger Value, BigInteger Period) Crt(
        IReadOnlyList<BigInteger> residues, IReadOnlyList<BigInteger> moduli,
        bool manual = false)
    {
        if (residues.Count == 0 || residues.Count != moduli.Count)
            throw new ArgumentException("CRT requires matching nonempty inputs.");
        BigInteger value = 0, period = 1;
        for (int index = 0; index < residues.Count; index++)
        {
            BigInteger modulus = moduli[index];
            if (modulus <= 0) throw new ArgumentException("CRT moduli must be positive.");
            BigInteger common = manual ? GcdManual(period, modulus) :
                BigInteger.GreatestCommonDivisor(period, modulus);
            BigInteger difference = residues[index] - value;
            if (difference % common != 0) throw new ArgumentException("Inconsistent congruences.");
            BigInteger reduced = modulus / common;
            // A compatible divisor of the current period adds no restriction.
            if (reduced.IsOne) continue;
            BigInteger step = difference / common * Inverse(period / common, reduced);
            value += period * Mod(step, reduced);
            period *= reduced;
            value = Mod(value, period);
        }
        return (value, period);
    }

    public static int[] SmallPrimeFactors(BigInteger value, int limit)
    {
        if (value < 1 || limit < 2) throw new ArgumentException("Invalid factor range.");
        List<int> factors = [];
        for (int candidate = 2; candidate <= limit && (BigInteger)candidate * candidate <= value;
             candidate = candidate == 2 ? 3 : candidate + 2)
        {
            if (value % candidate != 0) continue;
            factors.Add(candidate);
            while (value % candidate == 0) value /= candidate;
        }
        if (value > 1 && value <= limit) factors.Add((int)value);
        return [.. factors];
    }

    public static bool IsPrimeTrial(int value)
    {
        if (value < 2) return false;
        for (int divisor = 2; (long)divisor * divisor <= value; divisor++)
            if (value % divisor == 0) return false;
        return true;
    }

    public static BigInteger ExactOrderElement(
        BigInteger prime, BigInteger groupOrder, int order,
        Func<BigInteger, BigInteger, BigInteger, BigInteger>? power = null)
    {
        if (groupOrder % order != 0) throw new ArgumentException("Order does not divide group order.");
        power ??= BigInteger.ModPow;
        for (BigInteger candidate = 2; candidate < prime; candidate++)
        {
            BigInteger element = power(candidate, groupOrder / order, prime);
            if (element != 1 && power(element, order, prime) == 1) return element;
        }
        throw new ArgumentException("No exact-order element in the finite candidate range.");
    }

    public static BigInteger MultiplicativeKangaroo(
        BigInteger @base, BigInteger target, BigInteger prime,
        BigInteger lower, BigInteger upper, int jumpBits, int runway = 4,
        bool manual = false)
    {
        if (prime <= 1 || BigInteger.GreatestCommonDivisor(@base, prime) != 1 ||
            lower < 0 || lower > upper || jumpBits is < 1 or > 30 || runway < 1)
            throw new ArgumentException("Invalid kangaroo parameters.");
        @base = Mod(@base, prime);
        target = Mod(target, prime);
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? PowModManual : BigInteger.ModPow;
        BigInteger[] jumps = Enumerable.Range(0, jumpBits).Select(index => BigInteger.One << index).ToArray();
        BigInteger[] points = jumps.Select(jump => power(@base, jump, prime)).ToArray();
        int tameSteps = checked((int)((BigInteger)runway *
            ((BigInteger.One << jumpBits) - 1) / jumpBits));
        BigInteger tameDistance = 0, tame = power(@base, upper, prime);
        for (int index = 0; index < tameSteps; index++)
        {
            int partition = (int)(tame % jumpBits);
            tameDistance += jumps[partition];
            tame = tame * points[partition] % prime;
        }
        BigInteger wildDistance = 0, wild = target, limit = upper - lower + tameDistance;
        int wildSteps = 0, wildStepCap = checked(4 * tameSteps);
        while (wildDistance <= limit)
        {
            if (wildSteps >= wildStepCap) break;
            wildSteps++;
            int partition = (int)(wild % jumpBits);
            wildDistance += jumps[partition];
            wild = wild * points[partition] % prime;
            if (wild != tame) continue;
            BigInteger result = upper + tameDistance - wildDistance;
            if (result >= lower && result <= upper && power(@base, result, prime) == target)
                return result;
            break;
        }
        BigInteger shifted = Mod(target * Inverse(power(@base, lower, prime), prime), prime);
        return lower + BoundedMultiplicativeLog(@base, shifted, prime, upper - lower, manual);
    }

    public static BigInteger BoundedMultiplicativeLog(
        BigInteger @base, BigInteger target, BigInteger modulus, BigInteger upper,
        bool manual = false)
    {
        if (modulus <= 1 || upper < 0 || BigInteger.GreatestCommonDivisor(@base, modulus) != 1)
            throw new ArgumentException("Invalid bounded logarithm parameters.");
        @base = Mod(@base, modulus);
        target = Mod(target, modulus);
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? PowModManual : BigInteger.ModPow;
        int width = checked((int)(OrderCertificates.IntegerSqrt(upper) + 1));
        Dictionary<BigInteger, int> babies = new(width);
        BigInteger baby = 1;
        for (int exponent = 0; exponent < width; exponent++)
        {
            if (!babies.TryAdd(baby, exponent))
            {
                if (babies.TryGetValue(target, out int direct) &&
                    power(@base, direct, modulus) == target)
                    return direct;
                throw new InvalidOperationException("Target is outside the generated subgroup.");
            }
            baby = baby * @base % modulus;
        }

        BigInteger factor = Inverse(power(@base, width, modulus), modulus);
        BigInteger giant = target;
        for (int index = 0; index < width; index++)
        {
            if (babies.TryGetValue(giant, out int babyExponent))
            {
                BigInteger candidate = (BigInteger)index * width + babyExponent;
                if (candidate <= upper && power(@base, candidate, modulus) == target)
                    return candidate;
            }
            giant = giant * factor % modulus;
        }
        throw new InvalidOperationException("Target is outside the stated interval.");
    }

    public static BigInteger BabyStepGiantStep(
        BigInteger @base, BigInteger target, int order, BigInteger prime,
        bool manual = false)
    {
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? PowModManual : BigInteger.ModPow;
        if (order < 1 || prime <= 1) throw new ArgumentException("Invalid finite-group search domain.");
        @base = Mod(@base, prime);
        target = Mod(target, prime);
        BigInteger root = manual ? OrderCertificates.IntegerSqrtManual(order) : 0;
        int width = manual ? checked((int)(root + (root * root < order ? 1 : 0))) :
            (int)Math.Ceiling(Math.Sqrt(order));
        Dictionary<BigInteger, int> table = [];
        BigInteger value = 1;
        for (int exponent = 0; exponent < width; exponent++)
        {
            table.TryAdd(value, exponent);
            value = value * @base % prime;
        }
        BigInteger factor = Inverse(power(@base, width, prime), prime);
        value = Mod(target, prime);
        for (int giant = 0; giant <= width; giant++)
        {
            if (table.TryGetValue(value, out int baby))
            {
                BigInteger result = (BigInteger)giant * width + baby;
                if (result < order && power(@base, result, prime) == target) return result;
            }
            value = value * factor % prime;
        }
        throw new ArgumentException("Discrete logarithm does not exist.");
    }

    public static BigInteger PohligHellmanSquareFree(
        BigInteger @base, BigInteger target, BigInteger prime, IReadOnlyList<int> factors,
        bool manual = false)
    {
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? PowModManual : BigInteger.ModPow;
        BigInteger product = factors.Aggregate(BigInteger.One, (current, factor) => current * factor);
        if (product != prime - 1) throw new ArgumentException("Incomplete square-free factorization.");
        BigInteger[] residues = new BigInteger[factors.Count];
        BigInteger[] moduli = new BigInteger[factors.Count];
        for (int index = 0; index < factors.Count; index++)
        {
            int factor = factors[index];
            BigInteger exponent = (prime - 1) / factor;
            residues[index] = BabyStepGiantStep(
                power(@base, exponent, prime),
                power(target, exponent, prime), factor, prime, manual);
            moduli[index] = factor;
        }
        (BigInteger result, BigInteger period) = Crt(residues, moduli, manual);
        if (period != prime - 1 || power(@base, result, prime) != Mod(target, prime))
            throw new InvalidOperationException("Pohlig-Hellman reconstruction failed.");
        return result;
    }

    public static BigInteger PrimePowerLog(
        BigInteger @base, BigInteger target, BigInteger modulus, BigInteger order,
        int radix, int exponent, bool manual = false)
    {
        if (modulus <= 1 || order <= 0 || radix < 2 || exponent < 0)
            throw new ArgumentException("Invalid prime-power logarithm domain.");
        @base = Mod(@base, modulus);
        target = Mod(target, modulus);
        Func<BigInteger, BigInteger, BigInteger> gcd = manual ? GcdManual :
            BigInteger.GreatestCommonDivisor;
        if (gcd(@base, modulus) != 1 || gcd(target, modulus) != 1)
            throw new ArgumentException("Logarithm requires group units.");
        BigInteger primePower = 1;
        for (int index = 0; index < exponent; index++) primePower *= radix;
        if (order % primePower != 0)
            throw new ArgumentException("Prime power must divide the group order.");
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? PowModManual : BigInteger.ModPow;
        BigInteger gamma = power(@base, order / radix, modulus);
        BigInteger residue = 0, place = 1;
        for (int index = 0; index < exponent; index++)
        {
            BigInteger nextPlace = place * radix;
            BigInteger corrected = target * Inverse(power(@base, residue, modulus), modulus) % modulus;
            BigInteger projected = power(corrected, order / nextPlace, modulus);
            BigInteger digit = BabyStepGiantStep(gamma, projected, radix, modulus, manual);
            residue += digit * place;
            place = nextPlace;
        }
        BigInteger cofactor = order / primePower;
        if (residue < 0 || residue >= primePower ||
            power(power(@base, cofactor, modulus), residue, modulus) != power(target, cofactor, modulus))
            throw new InvalidOperationException("Prime-power reconstruction failed.");
        return residue;
    }

    public static BigInteger PohligHellman(
        BigInteger @base, BigInteger target, BigInteger modulus, BigInteger order,
        IReadOnlyList<(int Radix, int Exponent)> factors, bool manual = false)
    {
        if (modulus <= 1 || order <= 0)
            throw new ArgumentException("Invalid finite-group logarithm domain.");
        @base = Mod(@base, modulus);
        target = Mod(target, modulus);
        Func<BigInteger, BigInteger, BigInteger> gcd = manual ? GcdManual :
            BigInteger.GreatestCommonDivisor;
        if (gcd(@base, modulus) != 1 || gcd(target, modulus) != 1)
            throw new ArgumentException("Logarithm requires group units.");
        if (order == 1)
        {
            if (target != 1) throw new ArgumentException("Target is outside the trivial subgroup.");
            return 0;
        }
        BigInteger[] moduli = new BigInteger[factors.Count];
        BigInteger period = 1;
        for (int index = 0; index < factors.Count; index++)
        {
            (int radix, int exponent) = factors[index];
            if (radix < 2 || exponent < 0) throw new ArgumentException("Invalid radix power.");
            BigInteger primePower = 1;
            for (int digit = 0; digit < exponent; digit++) primePower *= radix;
            moduli[index] = primePower;
            period = period / gcd(period, primePower) * primePower;
        }
        if (period != order) throw new ArgumentException("Radix powers must cover the complete group order.");
        BigInteger[] residues = new BigInteger[factors.Count];
        for (int index = 0; index < factors.Count; index++)
        {
            (int radix, int exponent) = factors[index];
            residues[index] = PrimePowerLog(@base, target, modulus, order, radix, exponent, manual);
        }
        (BigInteger result, BigInteger recoveredPeriod) = Crt(residues, moduli, manual);
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? PowModManual : BigInteger.ModPow;
        if (recoveredPeriod != order || power(@base, result, modulus) != target)
            throw new InvalidOperationException("Pohlig-Hellman reconstruction failed.");
        return result;
    }
}
