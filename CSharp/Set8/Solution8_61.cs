using System.Numerics;
using System.Security.Cryptography;

namespace Cryptopals.Set8;

internal sealed record RsaDuplicateKey(BigInteger Exponent, BigInteger Modulus, BigInteger PrivateExponent,
    BigInteger ResidueP, BigInteger ResidueQ);
internal sealed record DuplicateSignatureResult((BigInteger R, BigInteger S) Signature, EcPoint OriginalPublic,
    EcPoint ForgedBase, EcPoint ForgedPublic, BigInteger RsaSignature, BigInteger OriginalRsaModulus,
    RsaDuplicateKey ForgedRsa);

internal static class Solution8_61
{
    private static readonly BigInteger EcdsaSecret = 19088743, EcdsaNonce = 20987654321, EveSecret = 1193046;
    private static readonly BigInteger AliceP = BigInteger.Parse("252919978488117916147778994275562072491");
    private static readonly BigInteger AliceQ = BigInteger.Parse("212353757101997844028225694411779588517");
    private static readonly BigInteger EveP = BigInteger.Parse("256506591665354626269327547665898509323");
    private static readonly BigInteger EveQ = BigInteger.Parse("282840698749570181558994025078942162439");
    private static readonly int[] EvePFactors = [2, 5077, 185971, 162989, 50873, 28661, 182009, 83117, 37783];
    private static readonly int[] EveQFactors = [2, 120551, 37199, 70879, 15329, 77137, 1327, 92987, 74377, 41];

    internal static BigInteger MessageHash(bool manual = false) => new(
        manual ? Set4.Hashes.Sha1DigestManual(Protocol.Message) : SHA1.HashData(Protocol.Message),
        true, true);

    internal static (BigInteger R, BigInteger S) Sign(BigInteger message, BigInteger secret, BigInteger nonce)
    {
        if (nonce < 1 || nonce >= Curves.BaseOrder)
            throw new ArgumentOutOfRangeException(nameof(nonce), "ECDSA nonce is outside the subgroup.");
        EcPoint point = Curves.Weierstrass.Scale(Curves.BasePoint, nonce) ??
            throw new InvalidOperationException("Nonce produced infinity.");
        BigInteger r = point.X % Curves.BaseOrder;
        BigInteger s = NumberTheory.Mod((message + secret * r) * NumberTheory.Inverse(nonce, Curves.BaseOrder), Curves.BaseOrder);
        if (r.IsZero || s.IsZero) throw new InvalidOperationException("Degenerate signature.");
        return (r, s);
    }

    internal static bool Verify(BigInteger message, (BigInteger R, BigInteger S) signature,
        EcPoint? publicPoint, EcPoint? basePoint)
    {
        (BigInteger r, BigInteger s) = signature;
        if (publicPoint is null || basePoint is null || r < 1 || r >= Curves.BaseOrder || s < 1 || s >= Curves.BaseOrder)
            return false;
        if (!Curves.Weierstrass.Contains(publicPoint) || !Curves.Weierstrass.Contains(basePoint))
            return false;
        if (Curves.Weierstrass.Scale(publicPoint, Curves.BaseOrder, false) is not null ||
            Curves.Weierstrass.Scale(basePoint, Curves.BaseOrder, false) is not null)
            return false;
        BigInteger inverse = NumberTheory.Inverse(s, Curves.BaseOrder);
        EcPoint? result = Curves.Weierstrass.Add(
            Curves.Weierstrass.Scale(basePoint, message * inverse % Curves.BaseOrder),
            Curves.Weierstrass.Scale(publicPoint, r * inverse % Curves.BaseOrder));
        return result is not null && result.Value.X % Curves.BaseOrder == r;
    }

    private static (EcPoint Base, EcPoint Public) DuplicateEcdsa(BigInteger message,
        (BigInteger R, BigInteger S) signature, EcPoint publicPoint, BigInteger chosenSecret)
    {
        if (chosenSecret < 1 || chosenSecret >= Curves.BaseOrder)
            throw new ArgumentOutOfRangeException(nameof(chosenSecret));
        if (!Verify(message, signature, publicPoint, Curves.BasePoint))
            throw new ArgumentException("Original ECDSA signature or public domain is invalid.");
        BigInteger inverse = NumberTheory.Inverse(signature.S, Curves.BaseOrder);
        BigInteger u1 = message * inverse % Curves.BaseOrder, u2 = signature.R * inverse % Curves.BaseOrder;
        EcPoint signingPoint = Curves.Weierstrass.Add(
            Curves.Weierstrass.Scale(Curves.BasePoint, u1),
            Curves.Weierstrass.Scale(publicPoint, u2)) ?? throw new InvalidOperationException();
        BigInteger coefficient = (u1 + u2 * chosenSecret) % Curves.BaseOrder;
        EcPoint forgedBase = Curves.Weierstrass.Scale(signingPoint,
            NumberTheory.Inverse(coefficient, Curves.BaseOrder)) ?? throw new InvalidOperationException();
        EcPoint forgedPublic = Curves.Weierstrass.Scale(forgedBase, chosenSecret) ?? throw new InvalidOperationException();
        return (forgedBase, forgedPublic);
    }

    private static bool ValidFactorTable(BigInteger prime, int[] factors) =>
        factors.Aggregate(BigInteger.One, (product, factor) => product * factor) == prime - 1 &&
        factors.All(factor => NumberTheory.IsPrimeTrial(factor) &&
            Set5.Arithmetic.IsProbablePrime(factor, manual: true));

    private static bool FactorTableFixture()
    {
        int[] compositeTable = [EvePFactors[0] * EvePFactors[1], .. EvePFactors[2..]];
        return ValidFactorTable(EveP, EvePFactors) && ValidFactorTable(EveQ, EveQFactors) &&
            compositeTable.Aggregate(BigInteger.One, (product, factor) => product * factor) == EveP - 1 &&
            !ValidFactorTable(EveP, compositeTable);
    }

    private static RsaDuplicateKey DuplicateRsa(
        BigInteger message, BigInteger signature, bool manual = false)
    {
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? NumberTheory.PowModManual : BigInteger.ModPow;
        foreach ((BigInteger prime, int[] factors) in new[] { (EveP, EvePFactors), (EveQ, EveQFactors) })
        {
            if (!ValidFactorTable(prime, factors))
                throw new InvalidOperationException("RSA subgroup factor table is incomplete or composite.");
            foreach (int factor in factors)
                if (power(signature, (prime - 1) / factor, prime) == 1 ||
                    power(message, (prime - 1) / factor, prime) == 1)
                    throw new InvalidOperationException("Selected values are not primitive roots.");
        }
        BigInteger ep = NumberTheory.PohligHellmanSquareFree(
            signature, message, EveP, EvePFactors, manual);
        BigInteger eq = NumberTheory.PohligHellmanSquareFree(
            signature, message, EveQ, EveQFactors, manual);
        (BigInteger exponent, BigInteger period) = NumberTheory.Crt(
            [ep, eq], [EveP - 1, EveQ - 1], manual);
        BigInteger periodGcd = manual
            ? NumberTheory.GcdManual(EveP - 1, EveQ - 1)
            : BigInteger.GreatestCommonDivisor(EveP - 1, EveQ - 1);
        BigInteger expectedPeriod = (EveP - 1) / periodGcd * (EveQ - 1);
        BigInteger exponentGcd = manual
            ? NumberTheory.GcdManual(exponent, period)
            : BigInteger.GreatestCommonDivisor(exponent, period);
        if (period != expectedPeriod || exponentGcd != 1)
            throw new InvalidOperationException("New RSA exponent is not invertible modulo lambda(N).");
        BigInteger modulus = EveP * EveQ;
        if (power(signature, exponent, modulus) != message) throw new InvalidOperationException();
        return new(exponent, modulus, NumberTheory.Inverse(exponent, period), ep, eq);
    }

    public static DuplicateSignatureResult Solve(bool manual = false)
    {
        BigInteger hash = MessageHash(manual);
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? NumberTheory.PowModManual : BigInteger.ModPow;
        EcPoint originalPublic = Curves.Weierstrass.Scale(Curves.BasePoint, EcdsaSecret) ?? throw new InvalidOperationException();
        (BigInteger R, BigInteger S) signature = Sign(hash, EcdsaSecret, EcdsaNonce);
        (EcPoint forgedBase, EcPoint forgedPublic) = DuplicateEcdsa(hash, signature, originalPublic, EveSecret);
        if (!Verify(hash, signature, originalPublic, Curves.BasePoint) || !Verify(hash, signature, forgedPublic, forgedBase))
            throw new InvalidOperationException("ECDSA duplicate domain failed.");
        BigInteger originalModulus = AliceP * AliceQ;
        BigInteger privateExponent = NumberTheory.Inverse(3, (AliceP - 1) * (AliceQ - 1));
        BigInteger rsaSignature = power(hash, privateExponent, originalModulus);
        if (power(rsaSignature, 3, originalModulus) != hash)
            throw new InvalidOperationException("Original RSA signature failed.");
        RsaDuplicateKey rsa = DuplicateRsa(hash, rsaSignature, manual);
        return new(signature, originalPublic, forgedBase, forgedPublic, rsaSignature, originalModulus, rsa);
    }

    public static bool Challenge61()
    {
        DuplicateSignatureResult result = Solve();
        BigInteger hash = MessageHash();
        // Cross-check host outputs against ConcreteDuplicateECDSA61 and
        // ConcreteDuplicateRSA61; Solve computes these values independently.
        bool certifiedFixture =
            hash == BigInteger.Parse("550901829308655243018962463833083997855370562535") &&
            result.Signature == (
                BigInteger.Parse("18823971629908986161849888554206391952"),
                BigInteger.Parse("22743746501825910843330874883473695457")) &&
            result.ForgedBase == Curves.Weierstrass.Scale(Curves.BasePoint,
                BigInteger.Parse("11204145608287450442926311607976434335")) &&
            result.ForgedPublic == Curves.Weierstrass.Scale(Curves.BasePoint,
                BigInteger.Parse("9119468887329204108210470979343420517")) &&
            result.RsaSignature == BigInteger.Parse(
                "11118067146162198301837124888637374440239103184733190444552053483998549863705") &&
            result.ForgedRsa == new RsaDuplicateKey(
                BigInteger.Parse("34038530502615220067101274431119002627959477714949081200026548804681257521443"),
                BigInteger.Parse("72550503620499577397224350348635430442873308963504652262102670498864221918797"),
                BigInteger.Parse("8291194931303435497405987757975604776300689393345674371732329921360867029295"),
                BigInteger.Parse("24403362675843152154052507037390991977"),
                BigInteger.Parse("158975631133567689259057621831224713623"));
        EcPoint? orderTwo = Curves.Weierstrass.PointFromX(178);
        EcPoint? orderTwoManual = Curves.Weierstrass.PointFromXManual(178);
        return certifiedFixture && FactorTableFixture() &&
            result == Solve(manual: true) && hash == MessageHash(manual: true) &&
            orderTwo is not null && orderTwoManual == orderTwo &&
            Curves.Weierstrass.Scale(orderTwo, 2) is null &&
            Curves.Weierstrass.Scale(orderTwo, Curves.BaseOrder) is not null &&
            !Verify(hash, result.Signature, orderTwo, Curves.BasePoint) &&
            !Verify(hash, result.Signature, result.OriginalPublic, orderTwo) &&
            result.OriginalPublic != result.ForgedPublic && result.ForgedBase != Curves.BasePoint &&
            Verify(hash, result.Signature, result.OriginalPublic, Curves.BasePoint) &&
            Verify(hash, result.Signature, result.ForgedPublic, result.ForgedBase) &&
            result.ForgedRsa.Modulus > result.OriginalRsaModulus &&
            BigInteger.ModPow(result.RsaSignature, result.ForgedRsa.Exponent, result.ForgedRsa.Modulus) == hash &&
            result.ForgedRsa.Exponent != 3;
    }
}
