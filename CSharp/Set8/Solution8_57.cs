using System.Numerics;

namespace Cryptopals.Set8;

internal sealed record ConfinementResult(
    BigInteger Recovered, BigInteger Secret, BigInteger ModulusProduct,
    BigInteger[] Moduli, BigInteger[] Residues)
{
    public long TagComparisons
    {
        get
        {
            long total = 0;
            foreach (BigInteger residue in Residues) total += checked((long)residue + 1);
            return total;
        }
    }
}

internal sealed class HonestAlice(BigInteger secret)
{
    public BigInteger PublicKey(bool manual) =>
        manual ? NumberTheory.PowModManual(Solution8_57.G, secret, Solution8_57.P) :
            BigInteger.ModPow(Solution8_57.G, secret, Solution8_57.P);

    public bool Accepts(BigInteger bobPublic, byte[] packet, bool manual)
    {
        BigInteger shared = manual ?
            NumberTheory.PowModManual(bobPublic, secret, Solution8_57.P) :
            BigInteger.ModPow(bobPublic, secret, Solution8_57.P);
        return Protocol.Equal(packet, Protocol.Mac(Protocol.Encode(shared, manual), manual), manual);
    }
}

internal static class Solution8_57
{
    internal static readonly BigInteger P = BigInteger.Parse("7199773997391911030609999317773941274322764333428698921736339643928346453700085358802973900485592910475480089726140708102474957429903531369589969318716771");
    internal static readonly BigInteger G = BigInteger.Parse("4565356397095740655436854503483826832136106141639563487732438195343690437606117828318042418238184896212352329118608100083187535033402010599512641674644143");
    internal static readonly BigInteger Q = BigInteger.Parse("236234353446506858198510045061214171961");
    internal static readonly BigInteger J = (P - 1) / Q;
    internal static readonly BigInteger Secret = BigInteger.Parse("193627800198313205414788639547381244731");
    internal static readonly BigInteger AliceSecret = BigInteger.Parse("83649384929387493857493847388493748375");

    private static bool HonestExchange(bool manual)
    {
        HonestAlice alice = new(AliceSecret);
        MultiplicativeVictim bob = new(Secret, P);
        BigInteger bobPublic = bob.PublicKey(G, manual);
        byte[] packet = manual ? bob.ExchangeManual(alice.PublicKey(manual)) :
            bob.Exchange(alice.PublicKey(manual));
        return alice.Accepts(bobPublic, packet, manual);
    }

    public static int RecoverResidue(Func<BigInteger, byte[]> oracle, int order, bool manual)
    {
        if (order < 2) throw new ArgumentOutOfRangeException(nameof(order));
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? NumberTheory.PowModManual : BigInteger.ModPow;
        BigInteger element = NumberTheory.ExactOrderElement(P, P - 1, order, power), shared = 1;
        byte[] expected = oracle(element);
        for (int residue = 0; residue < order; residue++)
        {
            if (Protocol.Equal(expected, Protocol.Mac(Protocol.Encode(shared, manual), manual), manual))
                return residue;
            shared = shared * element % P;
        }
        throw new InvalidOperationException("Subgroup oracle failed.");
    }

    public static ConfinementResult Solve(BigInteger? secret = null, bool manual = true)
    {
        BigInteger secretValue = secret ?? Secret;
        if (secretValue < 0 || secretValue >= Q)
            throw new ArgumentOutOfRangeException(nameof(secret));
        MultiplicativeVictim victim = new(secretValue, P);
        List<BigInteger> moduli = [], residues = [];
        BigInteger product = 1;
        foreach (int order in NumberTheory.SmallPrimeFactors(J, 65535))
        {
            moduli.Add(order);
            residues.Add(RecoverResidue(manual ? victim.ExchangeManual : victim.Exchange, order, manual));
            product *= order;
            if (product > Q) break;
        }
        (BigInteger recovered, BigInteger period) = NumberTheory.Crt(residues, moduli, manual);
        BigInteger publicKey = manual ? NumberTheory.PowModManual(G, recovered, P) :
            BigInteger.ModPow(G, recovered, P);
        if (recovered < 0 || recovered >= Q || publicKey != victim.PublicKey(G, manual))
            throw new ArithmeticException("Subgroup residues failed public-key verification.");
        return new(recovered, secretValue, period, [.. moduli], [.. residues]);
    }

    public static bool Challenge57()
    {
        ConfinementResult result = Solve(manual: true);
        ConfinementResult reference = Solve(manual: false);
        bool boundariesAgree = new[] { BigInteger.One, Q - 1 }.All(secret =>
        {
            ConfinementResult boundary = Solve(secret, manual: true);
            ConfinementResult baseline = Solve(secret, manual: false);
            return boundary.Recovered == secret && boundary.ModulusProduct > Q &&
                boundary.Moduli.SequenceEqual(baseline.Moduli) &&
                boundary.Residues.SequenceEqual(baseline.Residues);
        });
        return boundariesAgree && HonestExchange(manual: true) &&
            HonestExchange(manual: false) &&
            NumberTheory.PowModManual(G, Q, P) == 1 &&
            result.ModulusProduct > Q && result.Recovered == result.Secret &&
            result.Recovered == reference.Recovered &&
            result.Moduli.SequenceEqual(reference.Moduli) &&
            result.Residues.SequenceEqual(reference.Residues);
    }
}
