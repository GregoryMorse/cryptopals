using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>Regular signed eta targets by exact value/tangent arithmetic.</summary>
internal static class SeaRegular
{
    private static T Difference<T>(SeaProposal.Arithmetic<T> o, int s, T g, T j)
    {
        var c = o.Constant; var mul = o.Mul; var div = o.Div;
        T four = div(j, o.Sub(j, c(1728)));
        T dg = mul(g, o.Partial(g, j, 1, 0)), dj = mul(j, o.Partial(g, j, 0, 1));
        return div(mul(mul(c(-12), four), dj), mul(mul(c(s), four), dg));
    }

    private static T Fourth<T>(SeaProposal.Arithmetic<T> o, int ell, int s, T g, T j)
    {
        var c = o.Constant; var add = o.Add; var sub = o.Sub; var mul = o.Mul;
        var div = o.Div; var neg = o.Neg; var power = o.Power;
        T four = div(j, sub(j, c(1728)));
        T eg = o.Partial(g, j, 1, 0), ej = o.Partial(g, j, 0, 1), exy = o.Partial(g, j, 1, 1);
        T dg = mul(g, eg), dj = mul(j, ej), h = Difference(o, s, g, j);
        T gDot = mul(mul(div(c(-s), c(12)), h), g), jDot = neg(j);
        T dgDot = add(mul(gDot, eg), mul(g, add(
            mul(gDot, o.Partial(g, j, 2, 0)), mul(jDot, exy))));
        T djDot = add(mul(jDot, ej), mul(j, add(
            mul(jDot, o.Partial(g, j, 0, 2)), mul(gDot, exy))));
        T serre = mul(div(c(-12), c(s)), add(
            div(mul(add(div(neg(four), c(2)),
                div(power(four, 2), mul(c(3), power(four, 2)))), dj), dg),
            div(mul(div(four, four), sub(mul(djDot, dg), mul(dj, dgDot))), power(dg, 2))));
        return div(add(add(four, power(h, 2)), mul(c(12), serre)), power(c(ell), 2));
    }

    private readonly record struct Jet<T>(T Value, T Tangent);

    private static SeaProposal.Arithmetic<Jet<T>> Jets<T>(SeaProposal.Arithmetic<T> o)
    {
        var c = o.Constant; var add = o.Add; var sub = o.Sub; var mul = o.Mul;
        var div = o.Div; var neg = o.Neg; var power = o.Power;
        Jet<T> Product(Jet<T> a, Jet<T> b) => new(mul(a.Value, b.Value),
            add(mul(a.Tangent, b.Value), mul(a.Value, b.Tangent)));
        Jet<T> Quotient(Jet<T> a, Jet<T> b)
        {
            T value = div(a.Value, b.Value);
            return new(value, div(sub(a.Tangent, mul(value, b.Tangent)), b.Value));
        }
        Jet<T> Exponent(Jet<T> a, int n) => new(power(a.Value, n),
            n == 0 ? c(0) : mul(mul(c(n), power(a.Value, n - 1)), a.Tangent));
        return new(o.Coefficients, n => new(c(n), c(0)),
            (a, b) => new(add(a.Value, b.Value), add(a.Tangent, b.Tangent)),
            (a, b) => new(sub(a.Value, b.Value), sub(a.Tangent, b.Tangent)),
            Product, Quotient, a => new(neg(a.Value), neg(a.Tangent)), Exponent);
    }

    /// <summary>No target-j inverse, dual partial, square root or favored sign.</summary>
    internal static (BigInteger A, BigInteger B, BigInteger Sum) Proposal(
        BigInteger a, BigInteger b, BigInteger p, EtaModular.Relation relation, BigInteger g)
    {
        var o = SeaProposal.FieldArithmetic(relation, p);
        var c = o.Constant; var mul = o.Mul; var div = o.Div; var power = o.Power;
        int ell = relation.Ell, s = relation.S;
        a = c(a); b = c(b); g = c(g);
        BigInteger q = div(mul(c(2), a), mul(c(3), b));
        if (q.IsZero) throw new ArgumentException("The regular eta route requires a nonspecial source.");
        BigInteger j = div(mul(c(6912), power(a, 3)),
            o.Add(mul(c(4), power(a, 3)), mul(c(27), power(b, 2))));
        BigInteger h = Difference(o, s, g, j), gDot = mul(mul(div(c(-s), c(12)), h), g);
        Jet<BigInteger> four = Fourth(Jets(o), ell, s, new(g, gDot), new(j, o.Neg(j)));
        BigInteger t = div(j, o.Sub(j, c(1728)));
        BigInteger six = div(o.Sub(mul(o.Sub(o.Sub(mul(c(3), t), c(2)), h), four.Value),
            mul(c(3), four.Tangent)), c(ell));
        BigInteger qInv = NumberTheory.Inverse(q, p);
        return (mul(mul(mul(c(-3), power(c(ell), 4)), four.Value), power(qInv, 2)),
            mul(mul(mul(c(-2), power(c(ell), 6)), six), power(qInv, 3)),
            mul(div(mul(c(-ell), h), c(2)), qInv));
    }
}
