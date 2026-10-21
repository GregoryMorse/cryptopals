using System.Numerics;
using System.Security.Cryptography;

namespace Cryptopals.Set8;

internal sealed record InvalidCurveResult(EcPoint Shared, BigInteger Recovered, BigInteger Secret,
    BigInteger ModulusProduct, int Subgroups);

internal static class Solution8_59
{
    private static readonly (int B, BigInteger GroupOrder, int Factor)[] Subgroups =
    [
        (210, BigInteger.Parse("233970423115425145550826547352470124412"), 3),
        (210, BigInteger.Parse("233970423115425145550826547352470124412"), 11),
        (210, BigInteger.Parse("233970423115425145550826547352470124412"), 23),
        (210, BigInteger.Parse("233970423115425145550826547352470124412"), 31),
        (210, BigInteger.Parse("233970423115425145550826547352470124412"), 89),
        (210, BigInteger.Parse("233970423115425145550826547352470124412"), 4999),
        (210, BigInteger.Parse("233970423115425145550826547352470124412"), 28411),
        (210, BigInteger.Parse("233970423115425145550826547352470124412"), 45361),
        (504, BigInteger.Parse("233970423115425145544350131142039591210"), 5),
        (504, BigInteger.Parse("233970423115425145544350131142039591210"), 7),
        (504, BigInteger.Parse("233970423115425145544350131142039591210"), 61),
        (504, BigInteger.Parse("233970423115425145544350131142039591210"), 12157),
        (504, BigInteger.Parse("233970423115425145544350131142039591210"), 34693),
        (727, BigInteger.Parse("233970423115425145545378039958152057148"), 37),
        (727, BigInteger.Parse("233970423115425145545378039958152057148"), 67),
        (727, BigInteger.Parse("233970423115425145545378039958152057148"), 607),
        (727, BigInteger.Parse("233970423115425145545378039958152057148"), 1979)
    ];
    internal static readonly BigInteger Secret = BigInteger.Parse("21483256643308447154063720556140949517");
    private static readonly Lazy<OrderCertificate[]> PublishedCertificates = new(() =>
    [
        OrderCertificates.Certify(Curves.Weierstrass, Curves.CurveOrder),
        .. Subgroups.GroupBy(entry => entry.B).Select(group =>
            OrderCertificates.Certify(new WeierstrassCurve(Curves.Field, -95051, group.Key),
                group.First().GroupOrder))
    ]);

    internal static IReadOnlyList<OrderCertificate> VerifyPublishedOrders() => PublishedCertificates.Value;

    internal static SchoofCount CountCurveOrder(WeierstrassCurve curve) =>
        Schoof.Count(curve.A, curve.B, curve.Prime);

    internal static SeaCountResult CountCurveOrderSea(WeierstrassCurve curve) =>
        SeaPointCount.Count(curve.A, curve.B, curve.Prime);

    private static EcPoint ExactPoint(WeierstrassCurve curve, BigInteger groupOrder, int order)
    {
        for (BigInteger x = 2; ; x++)
        {
            EcPoint? point = curve.PointFromX(x);
            if (point is null) continue;
            EcPoint? projected = curve.Scale(point, groupOrder / order);
            if (projected is not null && curve.Scale(projected, order) is null) return projected.Value;
        }
    }

    public static InvalidCurveResult Solve()
    {
        BigInteger bob = BigInteger.Parse("7012345678901234567890123456789012345");
        EcPoint? alicePublic = Curves.Weierstrass.Scale(Curves.BasePoint, Secret);
        EcPoint? bobPublic = Curves.Weierstrass.Scale(Curves.BasePoint, bob);
        EcPoint? shared = Curves.Weierstrass.Scale(bobPublic, Secret);
        if (shared is null || shared != Curves.Weierstrass.Scale(alicePublic, bob))
            throw new InvalidOperationException("ECDH agreement failed.");
        InvalidCurveVictim victim = new(Secret, Curves.Weierstrass);
        List<BigInteger> moduli = [], residues = [];
        BigInteger product = 1;
        foreach ((int b, BigInteger groupOrder, int order) in Subgroups)
        {
            WeierstrassCurve curve = new(Curves.Field, -95051, b);
            EcPoint point = ExactPoint(curve, groupOrder, order);
            byte[] expected = victim.Exchange(point);
            EcPoint? candidate = null;
            int residue = 0;
            for (; residue < order; residue++)
            {
                if (CryptographicOperations.FixedTimeEquals(expected, Protocol.Mac(Protocol.Encode(candidate)))) break;
                candidate = curve.Add(candidate, point, false);
            }
            if (residue == order) throw new InvalidOperationException("Invalid-curve oracle failed.");
            moduli.Add(order); residues.Add(residue); product *= order;
            if (product > Curves.BaseOrder) break;
        }
        (BigInteger recovered, BigInteger period) = NumberTheory.Crt(residues, moduli);
        return new(shared.Value, recovered, Secret, period, moduli.Count);
    }

    public static bool Challenge59()
    {
        InvalidCurveResult result = Solve();
        IReadOnlyList<OrderCertificate> certificates = VerifyPublishedOrders();
        SchoofCount independentlyCounted = CountCurveOrder(new WeierstrassCurve(1009, 2, 3));
        SchoofCount elementaryCounted = Schoof.CountElementary(2, 3, 1009);
        SeaCountResult seaCounted = CountCurveOrderSea(new WeierstrassCurve(1009, 2, 3));
        SchoofCount counted31 = Schoof.Count(2, 3, 2_147_483_647);
        return Curves.Weierstrass.Contains(Curves.BasePoint) &&
            Curves.Weierstrass.Scale(Curves.BasePoint, Curves.BaseOrder) is null &&
            Schoof.SelfCheckSmallFields() && Schoof.SelfCheckPolynomialDivision() &&
            Schoof.SelfCheckPolynomialMultiplication() &&
            Schoof.SelfCheckPolynomialReduction() &&
            Schoof.SelfCheckTorsionRepresentation() &&
            Schoof.SelfCheckFrobeniusCoordinates() &&
            Schoof.SelfCheckComponentSplit() &&
            Schoof.SelfCheckPublishedPsi5Certificate() &&
            Schoof.SelfCheckPublishedBaseResidues() &&
            SeaSmallPrime.SelfCheck() &&
            independentlyCounted.Order == 1068 &&
            seaCounted.Order == independentlyCounted.Order &&
            seaCounted.SchoofCrossChecks == seaCounted.Observations.Length &&
            seaCounted.Observations.Length > 0 &&
            SeaPointCount.VerifyCertifiedCount(seaCounted) &&
            elementaryCounted.Order == 1068 &&
            elementaryCounted.Modulus > 2 * 1009 &&
            counted31.Order == 2_147_477_024 &&
            certificates.Count == 4 && certificates.All(certificate =>
                certificate.GuaranteedPointOrder > certificate.HasseIntervalWidth) &&
            result.ModulusProduct > Curves.BaseOrder && result.Recovered == result.Secret;
    }
}
