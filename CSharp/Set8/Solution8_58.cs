using System.Numerics;
using System.Security.Cryptography;

namespace Cryptopals.Set8;

internal sealed record KangarooResult(BigInteger Vector20, BigInteger Vector40, BigInteger Residue,
    BigInteger ResidueModulus, BigInteger Quotient, BigInteger Recovered,
    BigInteger[] Moduli, BigInteger[] Residues);

internal static class Solution8_58
{
    private static readonly BigInteger P = BigInteger.Parse("11470374874925275658116663507232161402086650258453896274534991676898999262641581519101074740642369848233294239851519212341844337347119899874391456329785623");
    private static readonly BigInteger Q = BigInteger.Parse("335062023296420808191071248367701059461");
    private static readonly BigInteger J = (P - 1) / Q;
    private static readonly BigInteger G = BigInteger.Parse("622952335333961296978159266084741085889881358738459939978290179936063635566740258555167783009058567397963466103140082647486611657350811560630587013183357");
    private static readonly BigInteger Y20 = BigInteger.Parse("7760073848032689505395005705677365876654629189298052775754597607446617558600394076764814236081991643094239886772481052254010323780165093955236429914607119");
    private static readonly BigInteger Y40 = BigInteger.Parse("9388897478013399550694114614498790691034187453089355259602614074132918843899833277397448144245883225611726912025846772975325932794909655215329941809013733");
    private static readonly BigInteger Secret = BigInteger.Parse("289819783982947128902498613471169515821");
    private static KangarooResult? manualCached;
    private static KangarooResult? referenceCached;

    private static (BigInteger Residue, BigInteger Period, BigInteger[] Moduli,
        BigInteger[] Residues) Partial(bool manual)
    {
        MultiplicativeVictim victim = new(Secret, P);
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? NumberTheory.PowModManual : BigInteger.ModPow;
        int[] factors = NumberTheory.SmallPrimeFactors(J, 65535);
        List<BigInteger> residues = [];
        foreach (int order in factors)
        {
            BigInteger element = NumberTheory.ExactOrderElement(P, P - 1, order, power), shared = 1;
            byte[] expected = manual ? victim.ExchangeManual(element) : victim.Exchange(element);
            int residue = 0;
            for (; residue < order; residue++)
            {
                if (CryptographicOperations.FixedTimeEquals(expected, Protocol.Mac(Protocol.Encode(shared)))) break;
                shared = shared * element % P;
            }
            if (residue == order) throw new InvalidOperationException("Subgroup oracle failed.");
            residues.Add(residue);
        }
        BigInteger[] moduli = factors.Select(value => (BigInteger)value).ToArray();
        (BigInteger crtResidue, BigInteger period) = NumberTheory.Crt(residues, moduli);
        return (crtResidue, period, moduli, [.. residues]);
    }

    public static KangarooResult Solve(bool manual = true)
    {
        KangarooResult? cached = manual ? manualCached : referenceCached;
        if (cached is not null) return cached;
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? NumberTheory.PowModManual : BigInteger.ModPow;
        BigInteger vector20 = NumberTheory.MultiplicativeKangaroo(G, Y20, P, 0, 1 << 20, 7, manual: manual);
        BigInteger vector40 = NumberTheory.MultiplicativeKangaroo(G, Y40, P, 0, BigInteger.One << 40, 23, manual: manual);
        (BigInteger residue, BigInteger modulus, BigInteger[] moduli,
            BigInteger[] residues) = Partial(manual);
        BigInteger publicValue = power(G, Secret, P);
        BigInteger reducedBase = power(G, modulus, P);
        BigInteger reducedTarget = publicValue * NumberTheory.Inverse(power(G, residue, P), P) % P;
        BigInteger upper = (Q - 1 - residue) / modulus;
        BigInteger quotient = NumberTheory.MultiplicativeKangaroo(
            reducedBase, reducedTarget, P, 0, upper, 23, manual: manual);
        KangarooResult result = new(vector20, vector40, residue, modulus,
            quotient, residue + quotient * modulus, moduli, residues);
        if (manual) manualCached = result;
        else referenceCached = result;
        return result;
    }

    public static bool Challenge58()
    {
        KangarooResult result = Solve(manual: true);
        KangarooResult reference = Solve(manual: false);
        return result.Vector20 == reference.Vector20 &&
            result.Vector40 == reference.Vector40 &&
            result.Residue == reference.Residue &&
            result.ResidueModulus == reference.ResidueModulus &&
            result.Quotient == reference.Quotient &&
            result.Recovered == reference.Recovered &&
            result.Moduli.SequenceEqual(reference.Moduli) &&
            result.Residues.SequenceEqual(reference.Residues) &&
            result.Vector20 == 705485 && result.Vector40 == 359579674340 &&
            result.Recovered == Secret &&
            NumberTheory.BoundedMultiplicativeLog(2, BigInteger.ModPow(2, 37, 101), 101, 40) == 37 &&
            NumberTheory.BoundedMultiplicativeLog(2, NumberTheory.PowModManual(2, 37, 101),
                101, 40, manual: true) == 37 &&
            NumberTheory.BoundedMultiplicativeLog(4, 4, 15, 20) == 1 &&
            NumberTheory.BoundedMultiplicativeLog(4, 4, 15, 20, manual: true) == 1 &&
            NumberTheory.MultiplicativeKangaroo(2, BigInteger.ModPow(2, 10, 101),
                101, 5, 40, 4, 1) == 10;
    }
}
