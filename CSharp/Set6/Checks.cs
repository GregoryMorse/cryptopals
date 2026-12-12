using System.Numerics;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

internal static class Set6Checks
{
    public static void Run()
    {
        Check(Solution6_41.Challenge41(), "Replay-filtered RSA recovery");
        var small = RsaKeyPair.FromPrimes(101, 107);
        foreach (bool manual in new[] { false, true })
        {
            bool rejectedComposite = false;
            try { RsaKeyPair.FromPrimes(101 * 107, 109, manual: manual); }
            catch (ArgumentException) { rejectedComposite = true; }
            Check(rejectedComposite, "RSA rejects a composite factor past the tiny-prime screen");
        }
        for (int m = 0; m < 10807; m++) Check(small.PrivateTransform(small.Public.EncryptInt(m)) == m, "CRT including nonunits");
        var replay = new ReplayProtectedOracle(small);
        replay.DecryptOnce(small.Public.EncryptInt(42));
        Reject(() => replay.DecryptOnce(small.Public.EncryptInt(42)));
        Check(Solution6_41.RecoverPlaintext(small.Public, small.Public.EncryptInt(42), replay.DecryptOnce) == 42, "Fresh blinded ciphertext");
        Reject(() => Solution6_41.RecoverPlaintext(small.Public, 0, replay.DecryptOnce));
        var manualFixture = RsaEncoding.FixtureKeyManual(1024);
        var referenceFixture = RsaEncoding.FixtureKey(1024);
        Check(manualFixture.Public.Modulus == referenceFixture.Public.Modulus
            && Solution6_41.SolveManual().SequenceEqual(Solution6_41.Message),
            "Manual RSA blinding fixture and message parity");
        foreach (BigInteger value in new BigInteger[] { 0, 1, manualFixture.Public.Modulus - 1 })
            Check(manualFixture.PrivateTransformManual(value) == referenceFixture.PrivateTransform(value)
                && manualFixture.EncodeBlockManual(value).SequenceEqual(referenceFixture.EncodeBlock(value)),
                "Manual RSA CRT and fixed-width encoding parity");
        BigInteger original = small.Public.EncryptInt(42);
        foreach (int multiplier in new[] { 2, 3, 5 })
        {
            var manualOracle = new ReplayProtectedOracle(small, manual: true);
            Check(manualOracle.DecryptOnce(original) == 42, "Manual intercepted ciphertext");
            Reject(() => manualOracle.DecryptOnce(original));
            Check(Solution6_41.RecoverPlaintext(small.Public, original,
                manualOracle.DecryptOnce, multiplier, manual: true) == 42
                && manualOracle.Queries == 2, "Manual fresh blinded ciphertext");
        }
        foreach (int multiplier in new[] { 1, 101, 107, 10807 })
            Reject(() => Solution6_41.RecoverPlaintext(small.Public, original,
                _ => 0, multiplier, manual: true));
        Reject(() => Solution6_41.RecoverPlaintext(small.Public, 0, _ => 0, manual: true));
        Check(Solution6_42.Challenge42(), "e=3 signature forgery");
        var key = RsaEncoding.FixtureKey(1024);
        BigInteger signed = Solution6_42.Sign(Solution6_42.Message, key);
        BigInteger signedManual = Solution6_42.SignManual(Solution6_42.Message, RsaEncoding.FixtureKeyManual(1024));
        Check(signed == signedManual, "Manual signature parity");
        Check(Solution6_42.EncodedMessage(Solution6_42.Message, key.Width).SequenceEqual(
            Solution6_42.EncodedMessageManual(Solution6_42.Message, key.Width)), "Manual signature block parity");
        Check(Solution6_42.StrictVerifyManual(Solution6_42.Message, signedManual, key.Public), "Manual honest signature");
        Check(!Solution6_42.VulnerableVerifyManual("wrong"u8.ToArray(), Solution6_42.SolveManual(), key.Public), "Manual changed message rejected");
        Reject(() => Solution6_42.ForgeManual(Solution6_42.Message, new RsaPublicKey(key.Public.Modulus, 5)));
        Check(Solution6_42.StrictVerify(Solution6_42.Message, signed, key.Public), "Honest signature");
        Check(!Solution6_42.StrictVerify("wrong"u8.ToArray(), signed, key.Public), "Changed message rejected");
        Check(!Solution6_42.StrictVerify(Solution6_42.Message, 1, new RsaPublicKey(55)), "Short signature modulus");
        Check(Solution6_43.Challenge43(), "Published small-nonce transcript");
        Check(Dsa.StandardManual == Dsa.Standard, "Manual DSA parameters");
        Check(Dsa.HashIntegerManual(Solution6_45.Hello) == Dsa.HashInteger(Solution6_45.Hello), "Manual DSA hash");
        var recovered43 = Solution6_43.SolveManual();
        Check(recovered43 == Solution6_43.Solve(), "Manual DSA nonce recovery");
        Check(Solution6_44.Challenge44(), "Published repeated-nonce transcript");
        var records44 = Solution6_44.LoadRecords();
        var manualRecords44 = Solution6_44.LoadRecordsManual();
        Check(records44.Length == manualRecords44.Length && records44.Length == 11, "Manual DSA record count");
        for (int recordIndex = 0; recordIndex < records44.Length; recordIndex++)
            Check(records44[recordIndex].Message.SequenceEqual(manualRecords44[recordIndex].Message)
                && records44[recordIndex].Signature == manualRecords44[recordIndex].Signature
                && records44[recordIndex].MessageHash == manualRecords44[recordIndex].MessageHash, "Manual DSA record parity");
        Check(Solution6_44.DecimalIntegerManual("001234") == 1234, "Manual decimal parse");
        Reject(() => Solution6_44.DecimalIntegerManual("12x4"));
        var parameters = Dsa.Standard;
        BigInteger publicKey = Dsa.PublicKey(parameters, Solution6_45.Private);
        var signature = Dsa.Sign(Solution6_45.Hello, parameters, Solution6_45.Private, nonce: 271);
        Check(Dsa.Verify(Solution6_45.Hello, signature, parameters, publicKey), "Honest DSA");
        Check(Dsa.SignManual(Solution6_45.Hello, parameters, Solution6_45.Private, nonce: 271) == signature, "Manual DSA signature parity");
        Check(Dsa.VerifyManual(Solution6_45.Hello, signature, parameters, publicKey), "Manual DSA verification");
        Check(!Dsa.Verify(Solution6_45.Goodbye, signature, parameters, publicKey), "Changed DSA message");
        Check(Solution6_45.Challenge45(), "Degenerate generators");
        Check(Solution6_45.Solve().SequenceEqual(Solution6_45.SolveManual()), "Manual tampering parity");
        foreach (BigInteger generator in new BigInteger[] { 0, 1, parameters.P, parameters.P + 1 })
        {
            var invalid = parameters with { G = generator };
            Check(!Dsa.Verify(Solution6_45.Hello, signature, invalid, publicKey), "Strict parameter rejection");
            Reject(() => Dsa.Sign(Solution6_45.Hello, invalid, Solution6_45.Private, nonce: 271));
        }
        Check(Solution6_46.Challenge46(), "Published parity oracle");
        foreach (int m in new[] { 0, 1, 2, 101, 107, 5403, 5404, 10805, 10806 })
        {
            var oracle = new ParityOracle(small);
            Check(Solution6_46.RecoverPlaintext(small.Public, small.Public.EncryptInt(m), oracle.IsEven).Plaintext == m, "Parity interval endpoints");
            var manualOracle = new ParityOracle(small, manual: true);
            var recoveredManual = Solution6_46.RecoverPlaintextManual(
                small.Public, small.Public.EncryptInt(m), manualOracle.IsEven);
            Check(recoveredManual.Plaintext == m && recoveredManual.Queries == manualOracle.Queries, "Manual parity endpoints");
        }
        Check(Solution6_47.Challenge47(), "256-bit padding oracle");
        Check(Solution6_47.Solve().Message.SequenceEqual(Solution6_47.SolveManual().Message), "Manual simple padding oracle");
        Check(Solution6_48.Challenge48(), "768-bit complete padding oracle");
        BigInteger nonunitP = 2305843009213693951, nonunitQ = 2147483647;
        var nonunitPublic = new RsaPublicKey(nonunitP * nonunitQ, 65537);
        BigInteger nonunitCiphertext = nonunitPublic.EncryptInt(nonunitP);
        foreach (bool manual in new[] { false, true })
        {
            var trace = new BleichenbacherTrace();
            var recoveredNonunit = Bleichenbacher.RecoverPlaintext(nonunitPublic,
                nonunitCiphertext, _ => throw new InvalidOperationException("Oracle called"),
                assumeConforming: false, manual: manual, trace: trace);
            Check(recoveredNonunit == new BleichenbacherResult(nonunitP, 0, 0, 0, 1)
                && trace.BlindingFactor == 1 && trace.Bands.Count == 0
                && trace.Rounds.Count == 0, "Public nonunit factor recovery without oracle");
        }
        Check(Bleichenbacher.MergeIntervals([new(10, 12), new(1, 2), new(3, 8), new(7, 11)]).SequenceEqual([new Interval(1, 12)]), "Interval union");
        Check(Bleichenbacher.MergeIntervalsManual([new(10, 12), new(1, 2), new(3, 8), new(7, 11)]).SequenceEqual([new Interval(1, 12)]), "Manual interval union");
        Reject(() => RsaEncoding.Unpad([0, 2, 1, 0]));
        Reject(() => RsaEncoding.UnpadManual([0, 2, 1, 0]));
        Reject(() => RsaEncoding.Pad(new byte[22], 32, new FixtureEntropy()));
        Reject(() => Bleichenbacher.RecoverPlaintext(key.Public, 0, _ => false, false));
        Reject(() => Bleichenbacher.RecoverPlaintext(key.Public, 1, _ => false, false, maxQueries: 3));
        foreach ((int b, int n) in new[] { (2, 17), (5, 43), (10, 55) })
            for (int s = 1; s <= 100; s++)
            {
                var refined = Bleichenbacher.Refine([new(2 * b, 3 * b - 1)], s, n, b);
                var manualRefined = Bleichenbacher.Refine([new(2 * b, 3 * b - 1)], s, n, b, manual: true);
                Check(refined.SequenceEqual(manualRefined), "Manual interval refinement");
                for (int m = 2 * b; m < 3 * b; m++)
                    Check(refined.Any(interval => interval.Lower <= m && m <= interval.Upper) == (2 * b <= m * s % n && m * s % n < 3 * b), "Exhaustive interval refinement");
            }
        for (int value = -30; value <= 30; value++)
            for (int denominator = 1; denominator <= 9; denominator++)
            {
                Check(RsaEncoding.CeilDivide(value, denominator) == (BigInteger)Math.Ceiling((double)value / denominator), "Signed ceiling division");
                Check(RsaEncoding.FloorDivide(value, denominator) == (BigInteger)Math.Floor((double)value / denominator), "Signed floor division");
            }
        Console.WriteLine("Set 6: RSA blinding, signature forgery, DSA recovery and tampering, parity and complete padding oracles passed.");
    }
    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException("Set 6 failed: " + label);
    }
    private static void Reject(Action action)
    {
        try { action(); }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException("Expected argument rejection.");
    }
}
