using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>One eta proposal over a field or its complete fiber quotient.</summary>
internal static class SeaProposal
{
    internal sealed record Arithmetic<T>(BigInteger[][] Coefficients,
        Func<BigInteger, T> Constant, Func<T, T, T> Add, Func<T, T, T> Sub,
        Func<T, T, T> Mul, Func<T, T, T> Div, Func<T, T> Neg, Func<T, int, T> Power)
    {
        internal T Partial(T x, T y, int dx, int dy)
        {
            T result = Constant(0);
            for (int i = dx; i < Coefficients.Length; ++i)
                for (int j = dy; j < Coefficients[i].Length; ++j)
                {
                    BigInteger coefficient = Coefficients[i][j];
                    if (coefficient.IsZero) continue;
                    for (int k = 0; k < dx; ++k) coefficient *= i - k;
                    for (int k = 0; k < dy; ++k) coefficient *= j - k;
                    T term = Mul(Power(x, i - dx), Power(y, j - dy));
                    result = Add(result, Mul(Constant(coefficient), term));
                }
            return result;
        }
    }

    internal static (T A, T B, T Sum) Generic<T>(Arithmetic<T> o, int ell, int s, T a, T b, T g)
    {
        var c = o.Constant; var add = o.Add; var sub = o.Sub; var mul = o.Mul;
        var div = o.Div; var neg = o.Neg; var power = o.Power;
        T e4 = div(neg(a), c(3)), e6 = div(neg(b), c(2));
        T delta = div(sub(power(e4, 3), power(e6, 2)), c(1728));
        T j = div(power(e4, 3), delta);
        T eg = o.Partial(g, j, 1, 0), ej = o.Partial(g, j, 0, 1), exy = o.Partial(g, j, 1, 1);
        T dg = mul(g, eg), dj = mul(j, ej);
        T deltaL = div(mul(delta, power(g, 12 / s)), power(c(ell), 12));
        T e2 = div(mul(mul(neg(c(12)), e6), dj), mul(mul(c(s), e4), dg));
        T gDot = mul(mul(div(neg(c(s)), c(12)), e2), g);
        T jDot = div(mul(mul(neg(e4), e4), e6), delta);
        T e0 = div(e6, mul(e4, e2));
        T dgDot = add(mul(gDot, eg), mul(g, add(
            mul(gDot, o.Partial(g, j, 2, 0)), mul(jDot, exy))));
        T djDot = add(mul(jDot, ej), mul(j, add(
            mul(jDot, o.Partial(g, j, 0, 2)), mul(gDot, exy))));
        T e0Dot = div(sub(div(mul(neg(c(s)), dgDot), c(12)), mul(e0, djDot)), dj);
        T e4L = div(add(sub(e4, mul(e2, sub(add(
            div(mul(c(12), e0Dot), e0), div(mul(mul(c(6), e4), e4), e6)),
            div(mul(c(4), e6), e4)))), mul(e2, e2)), mul(c(ell), c(ell)));
        T jL = div(power(e4L, 3), deltaL);
        T f = div(power(c(ell), s), g);
        T fDot = div(mul(mul(c(s), e2), f), c(12));
        T jLDot = div(mul(neg(fDot), o.Partial(f, jL, 1, 0)), mul(c(ell), o.Partial(f, jL, 0, 1)));
        T e6L = div(mul(neg(e4L), jLDot), jL);
        return (mul(mul(neg(c(3)), power(c(ell), 4)), e4L),
            mul(mul(neg(c(2)), power(c(ell), 6)), e6L), div(mul(neg(c(ell)), e2), c(2)));
    }

    internal static Arithmetic<BigInteger> FieldArithmetic(EtaModular.Relation relation, BigInteger p) =>
        new(relation.Coefficients, n => NumberTheory.Mod(n, p),
            (a, b) => NumberTheory.Mod(a + b, p), (a, b) => NumberTheory.Mod(a - b, p),
            (a, b) => NumberTheory.Mod(a * b, p),
            (a, b) => NumberTheory.Mod(a * NumberTheory.Inverse(b, p), p),
            a => NumberTheory.Mod(-a, p), (a, n) => NumberTheory.PowModManual(a, n, p));

    internal static Arithmetic<BigInteger[]> QuotientArithmetic(
        EtaModular.Relation relation, BigInteger p, BigInteger[] fiber)
    {
        var polys = new PolynomialField(p);
        BigInteger[] Reduce(BigInteger[] value) => polys.Div(value, fiber).Remainder;
        return new(relation.Coefficients, n => Reduce([n]),
            (a, b) => Reduce(polys.Add(a, b)), (a, b) => Reduce(polys.Add(a, polys.Neg(b))),
            (a, b) => Reduce(polys.Mul(a, b)),
            (a, b) => Reduce(polys.Mul(a, polys.InverseMod(b, fiber))),
            polys.Neg, (a, n) => polys.PowerMod(a, n, fiber));
    }

    /// <summary>Unit checks establish the proved domain at every eta root.</summary>
    internal static bool AllRootsGuarded(EtaModular.Relation relation, BigInteger j, BigInteger p)
    {
        j = NumberTheory.Mod(j, p);
        if (p <= Math.Max(7, relation.Ell) || j.IsZero || j == 1728 % p) return false;
        BigInteger[] fiber = relation.Specialize(j, p);
        if (fiber.Length != relation.Ell + 2 || fiber[^1] != 1) return false;
        var ops = QuotientArithmetic(relation, p, fiber);
        try
        {
            BigInteger scale = NumberTheory.Mod(j * NumberTheory.Inverse(j - 1728, p), p);
            Generic(ops, relation.Ell, relation.S, ops.Constant(-3 * scale), ops.Constant(-2 * scale), [0, 1]);
        }
        catch (DivideByZeroException) { return false; }
        catch (ArgumentException) { return false; }
        return true;
    }
}
