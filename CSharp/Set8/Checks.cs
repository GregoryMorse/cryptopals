using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Text.Json;

namespace Cryptopals.Set8;

internal static class Set8Checks
{
    public static void Run()
    {
        CheckGeneralizedCrt();
        CheckLatticeInputShape();
        CheckDivisionPolynomials();
        CheckSchoofOddPrefix();
        CheckEtaModularRoutes();
        CheckAtkinPrimeDivisors();
        CheckAtkinDegreeController();
        CheckMontgomeryBoundaries();
        CheckPolynomialDivision();
        CheckPolynomialGcd();
        CheckPolynomialFactorization();
        Check(Gf128.Multiply((UInt128)1 << 127, 2) == 0x87,
            "GF(2^128) carry reduction");
        Check(Gf128.Multiply(
            UInt128.Parse("123456789abcdef0123456789abcdef0", NumberStyles.HexNumber,
                CultureInfo.InvariantCulture),
            UInt128.Parse("fedcba9876543210fedcba9876543210", NumberStyles.HexNumber,
                CultureInfo.InvariantCulture)) ==
            UInt128.Parse("25cfee53719bb81d3fd5f4496b81a195", NumberStyles.HexNumber,
                CultureInfo.InvariantCulture), "GF(2^128) mixed product");
        Check(Gf128.Multiply(2, Gf128.Power(2, -1)) == 1,
            "GF(2^128) negative exponent");
        Check(Gf128.LinearRoots([1]).Length == 0 && RejectsZeroPolynomial(),
            "GF(2^128) root-finder zero and constant cases");
        Check(Gf128.LinearRoots([0, 2, 3, 1]).SequenceEqual(new UInt128[] { 0, 1, 2 }) &&
            Gf128.LinearRoots([2, 1, 2, 1]).SequenceEqual(new UInt128[] { 1, 2 }),
            "GF(2^128) distinct and repeated linear roots");
        UInt128 frobenius = 2;
        for (int step = 0; step < 64; step++)
            frobenius = Gf128.Multiply(frobenius, frobenius);
        Check(frobenius == UInt128.Parse("61651fea6b5832b944e598a795a299f6",
            NumberStyles.HexNumber, CultureInfo.InvariantCulture),
            "GF(2^128) half-degree Frobenius certificate");
        Check(Gf128.Multiply(frobenius ^ 2,
            UInt128.Parse("9e4af928ddbc838a41a8cafd2c95b018",
                NumberStyles.HexNumber, CultureInfo.InvariantCulture)) == 1,
            "GF(2^128) half-degree inverse certificate");
        for (int step = 64; step < 128; step++)
            frobenius = Gf128.Multiply(frobenius, frobenius);
        Check(frobenius == 2, "GF(2^128) full-degree Frobenius certificate");
        var (tweak, queries) = Solution8_64.Accepted([1, 2, 4],
            candidate => (candidate & 3) == 0, 2);
        Check(tweak == 4 && queries == 7, "deterministic truncated-tag search");
        UInt128[][] rankMaps = Enumerable.Range(0, 3).Select(_ => new UInt128[128]).ToArray();
        rankMaps[0][31] = 1; rankMaps[1][31] = 1; rankMaps[2][31] = 2;
        BigInteger[] rankWindow = Solution8_64.ProgressWindow([1, 2, 4], rankMaps, [1, 2], 31);
        Check(rankWindow.SequenceEqual(new BigInteger[] { 1, 4 }),
            "truncated-tag window excludes a dependent rank effect");
        Check(Solution8_64.ExplicitSpanWindow([1, 2, 4], [1, 1, 2], 2)
            .SequenceEqual(rankWindow), "explicit-span reference selector agrees");
        var (rankTweak, rankQueries) = Solution8_64.Accepted(rankWindow,
            value => ((int)value & 5) == 5, 1);
        Check(rankTweak == 5 && rankQueries == 2,
            "rank-certified window finds an accepted advancing tweak");
        UInt128[][] probeMaps = [new UInt128[128]];
        probeMaps[0][0] = 1;
        int probeCalls = 0;
        var (zeroKey, zeroQueries) = Solution8_64.DisambiguateZeroKey(
            _ => { probeCalls++; return true; }, probeMaps, 1);
        var (nonzeroKey, nonzeroQueries) = Solution8_64.DisambiguateZeroKey(
            _ => false, probeMaps, 1);
        Check(zeroKey == 0 && nonzeroKey == 1 && zeroQueries == 1 &&
            nonzeroQueries == 1 && probeCalls == 1,
            "rank-127 probe distinguishes zero from the remaining key direction");
        CheckTruncatedOracleDeltaCache();
        Check(Solution8_57.Challenge57(), "small-subgroup confinement");
        Check(Solution8_58.Challenge58(), "Pollard kangaroo");
        Check(Solution8_59.Challenge59(), "invalid elliptic curves");
        Check(Solution8_60.ManualMacFixture(), "manual SHA/HMAC twist transcript parity");
        Check(Solution8_60.Challenge60(), "Montgomery twist and signs");
        TwistResult zeroResidue = Solution8_60.Solve(Solution8_60.AttackModulus);
        Check(zeroResidue.PartialCandidates.SequenceEqual([BigInteger.Zero]) &&
            zeroResidue.Recovered == Solution8_60.AttackModulus,
            "Montgomery twist zero-residue completion");
        Check(Solution8_61.Challenge61(), "duplicate signature keys");
        Check(Solution8_62.Challenge62(), "biased ECDSA lattice");
        Check(Solution8_63.Challenge63(), "repeated-nonce GCM");
        Check(Solution8_64.Challenge64(), "truncated-tag GCM");
        Check(Solution8_65.Challenge65(), "GCM length extension");
        Check(Solution8_65.CustomVictimFixture(), "victim-bound GCM length-extension fallback");
        CheckGcmHalfBlockLengthExtension();
        CheckP256CarryFault();
        CheckP256Booth();
        CheckFaultSha256Routes();
        Check(Solution8_66.Challenge66(), "deterministic fault oracle");
        CheckFault66Alternate();
        Check(Solution8_66.OfflineFallbackFixture(),
            "deterministic fault-search exhaustion completion");
        bool rejectsNoncanonicalFaultScalar = false;
        try { _ = new FaultOracle(Curves.BaseOrder, (int)Curves.BaseOrder.GetBitLength()); }
        catch (ArgumentException) { rejectsNoncanonicalFaultScalar = true; }
        Check(rejectsNoncanonicalFaultScalar, "fault oracle rejects ambiguous base scalars");
        GcmPacket vector = ManualGcm.Encrypt(new byte[16], new byte[12], new byte[16]);
        Check(Convert.ToHexStringLower(vector.Ciphertext) == "0388dace60b6a392f328c2b971b2fe78" &&
            Convert.ToHexStringLower(vector.Tag) == "ab6e47d42cec13bdf53a67b21257bddf", "NIST GCM vector");
        Console.WriteLine("Set 8: subgroups, elliptic curves, lattices, GCM algebra and fault attacks passed.");
    }

    internal static void CheckFault66Alternate()
    {
        Check(Solution8_66.MaxCandidateX - 1 >= 123 * (1024 * 59),
            "full-width conditional fault budget fits the host x scan");
        BigInteger alternateFaultScalar = BigInteger.Parse("0D3A5B79D13",
            NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        EcPoint alternateFaultPublic = Curves.Weierstrass.Scale(Curves.BasePoint,
            alternateFaultScalar)!.Value;
        FaultAttackResult alternateFault = Solution8_66.Recover(
            new FaultOracle(alternateFaultScalar, (int)alternateFaultScalar.GetBitLength()),
            alternateFaultPublic);
        Check(alternateFault.Recovered == alternateFaultScalar &&
            alternateFault.OracleQueries == 110 && alternateFault.CandidatePoints == 5574 &&
            !alternateFault.UsedOfflineFallback,
            "deterministic fault oracle recovers a second 40-bit scalar");
    }

    private static void CheckGeneralizedCrt()
    {
        Check(NumberTheory.Crt([3, 3], [4, 4]) == (3, 4) &&
            NumberTheory.Crt([11, 2], [12, 3]) == (11, 12),
            "generalized CRT accepts redundant compatible congruences");
        bool rejected = false;
        try { _ = NumberTheory.Crt([3, 2], [4, 4]); }
        catch (ArgumentException) { rejected = true; }
        Check(rejected, "generalized CRT rejects conflicting redundant congruences");
    }

    private static void CheckLatticeInputShape()
    {
        static bool Rejects(BigInteger[][] basis)
        {
            try { _ = Lattice.Reduce(basis); return false; }
            catch (ArgumentException) { return true; }
        }
        Check(Rejects([]) && Rejects([[1, 0], [1]]) &&
            Rejects([[0, 0]]) && Rejects([[1, 0], [2, 0]]),
            "LLL rejects empty, jagged and rank-deficient bases");
    }

    internal static void CheckEtaModularRoutes()
    {
        BigInteger[] primes =
        [
            101,
            1009,
            BigInteger.Parse("233970423115425145524320034830162017933",
                CultureInfo.InvariantCulture)
        ];
        foreach (int ell in new[] { 3, 5, 7, 11, 13, 17, 19 })
        {
            EtaModular.Relation integer = EtaModular.Generate(ell);
            Check(integer.Coefficients.Length == ell + 2 &&
                integer.Coefficients[^1].SequenceEqual([BigInteger.One]),
                "integer eta relation is monic of degree ell plus one");
            if (ell == 3)
            {
                BigInteger[][] expected =
                [
                    [729], [756, -1], [270], [36], [1]
                ];
                Check(integer.Coefficients.Length == expected.Length &&
                    integer.Coefficients.Zip(expected).All(pair =>
                        pair.First.SequenceEqual(pair.Second)),
                    "level-three eta relation matches the explicit Hauptmodul equation");
            }
            foreach (BigInteger p in primes)
            {
                EtaModular.Relation field = EtaModular.Generate(ell, p);
                Check(field.Coefficients.Length == integer.Coefficients.Length,
                    "eta relation X degree survives reduction");
                for (int x = 0; x < integer.Coefficients.Length; ++x)
                {
                    BigInteger[] reduced = integer.Coefficients[x]
                        .Select(value => (value % p + p) % p).ToArray();
                    int length = reduced.Length;
                    while (length > 0 && reduced[length - 1].IsZero) --length;
                    Check(field.Coefficients[x].SequenceEqual(reduced.Take(length)),
                        "integer and direct-field eta relation rows agree");
                }
                Check(field.Specialize(1728, p).SequenceEqual(integer.Specialize(1728, p)),
                    "integer and direct-field eta specializations agree");
                foreach (BigInteger j in new BigInteger[] { 0, 1728, p - 1 })
                    foreach (EtaModular.Relation relation in new[] { integer, field })
                    {
                        BigInteger[] specialized = relation.Specialize(j, p);
                        Check(specialized.Length == ell + 2 && specialized[^1].IsOne,
                            "specialized eta fiber passes the exact Atkin shape guard");
                    }
                if (ell == 3)
                    foreach (BigInteger h in new BigInteger[] { 1, 2, 3, 27, 243 })
                    {
                        BigInteger sourceJ = NumberTheory.Mod(
                            (h + 27) * BigInteger.Pow(h + 3, 3) * NumberTheory.Inverse(h, p), p);
                        BigInteger quotientJ = NumberTheory.Mod(
                            (h + 27) * BigInteger.Pow(h + 243, 3) *
                            NumberTheory.Inverse(BigInteger.Pow(h, 3), p), p);
                        BigInteger etaValue = 0;
                        foreach (BigInteger coefficient in integer.Specialize(sourceJ, p).Reverse())
                            etaValue = NumberTheory.Mod(etaValue * h + coefficient, p);
                        Check(etaValue.IsZero, "level-three eta Hauptmodul equation");
                        BigInteger phiValue = 0;
                        foreach (BigInteger coefficient in SeaSmallPrime.ClassicalPhi3At(sourceJ, p).Reverse())
                            phiValue = NumberTheory.Mod(phiValue * quotientJ + coefficient, p);
                        Check(phiValue.IsZero, "level-three eta pair satisfies classical Phi3");
                    }
            }
        }
        Check(SeaElkies.TraceResidue(0, 1, 101, 11) is null &&
            SeaElkies.TraceResidue(1, 0, 101, 11) is null &&
            SeaAtkin.TraceRestriction(0, 1, 101, 11) is null &&
            SeaAtkin.TraceRestriction(1, 0, 101, 11) is null,
            "ramified eta fibers defer to exact Schoof in both SEA branches");
        foreach ((int a, int b, int expected) in new[] { (0, 1, 102), (1, 0, 100) })
        {
            SeaCountResult count = SeaPointCount.Count(a, b, 101,
                verifyObservations: false);
            Check(count.Order == expected &&
                count.Observations.All(item => item.Method == "schoof"),
                "exceptional eta fibers complete with exact Schoof residues");
        }
        SeaPrimeObservation checkedSet = SeaPointCount.CertifyObservation(
            new(11, "atkin", [2, 13, 24], 5, "synthetic branch diagnostic"), 2);
        Check(checkedSet.Candidates.SequenceEqual([2]) &&
            checkedSet.Method == "atkin+schoof-checked" && checkedSet.ProjectiveOrder == 5 &&
            checkedSet.Diagnostic == "synthetic branch diagnostic",
            "independent Schoof check canonicalizes a retained SEA set");
        SeaPrimeObservation repairedSet = SeaPointCount.CertifyObservation(
            new(11, "atkin", [1, 3], 5), 2);
        Check(repairedSet.Candidates.SequenceEqual([2]) &&
            repairedSet.Method == "atkin+schoof-corrected",
            "independent Schoof check repairs a rejected SEA set");
        Check(SeaPointCount.CertifyObservation(new(11, "atkin", []), 2)
                .Candidates.SequenceEqual([2]),
            "independent Schoof check repairs an empty SEA set");
        int fallbackCalls = 0;
        var (elkiesFailure, elkiesFallback) = SeaPointCount.ObservePrime(11, true,
            () => throw new ArithmeticException("synthetic Elkies failure"),
            () => throw new InvalidOperationException("Atkin should not run"),
            () => { ++fallbackCalls; return 2; });
        Check(elkiesFallback && fallbackCalls == 1 &&
            elkiesFailure.Candidates.SequenceEqual([2]) &&
            elkiesFailure.Method == "schoof-after-sea-error" &&
            elkiesFailure.Diagnostic == "ArithmeticException: synthetic Elkies failure",
            "certified SEA records an Elkies exception and uses Schoof once");
        var (atkinFailure, atkinFallback) = SeaPointCount.ObservePrime(11, true,
            () => null,
            () => throw new ArgumentException("synthetic Atkin failure"),
            () => 2);
        Check(atkinFallback && atkinFailure.Diagnostic ==
            "ArgumentException: synthetic Atkin failure",
            "certified SEA records an Atkin exception and uses Schoof");
        bool surfaced = false;
        try
        {
            SeaPointCount.ObservePrime(11, false,
                () => throw new ArithmeticException("synthetic fast-route failure"),
                () => null, () => 2);
        }
        catch (ArithmeticException error)
        {
            surfaced = error.Message == "synthetic fast-route failure";
        }
        Check(surfaced, "fast SEA surfaces a branch exception for investigation");
        foreach (bool integer in new[] { false, true })
        {
            SeaCountResult certified = integer
                ? SeaPointCount.Count(2, 3, 1009, integerRelation: true)
                : SeaPointCount.Count(2, 3, 1009);
            Check(certified.Order == 1068 &&
                certified.SchoofCrossChecks == certified.Observations.Length &&
                certified.Observations.Select(item => item.Ell).SequenceEqual(
                    SchoofPrimes.SelectOdd(1009, 2 * OrderCertificates.IntegerSqrt(1009) + 2)) &&
                certified.PointAttempts == 0 && certified.MatchingWork == 0 &&
                certified.Observations.All(item => item.Candidates.Contains(
                    (int)NumberTheory.Mod(certified.Trace, item.Ell))),
                "certified SEA route reconstructs by independent Schoof and CRT");
            SeaPrimeObservation[] missingResidue = certified.Observations.ToArray();
            missingResidue[0] = missingResidue[0] with { Candidates = [] };
            Check(SeaPointCount.VerifyCertifiedCount(certified) &&
                !SeaPointCount.VerifyCertifiedCount(certified with
                {
                    Trace = certified.Trace + 1,
                    Order = certified.Order - 1,
                }) &&
                !SeaPointCount.VerifyCertifiedCount(certified with
                {
                    Observations = missingResidue,
                }),
                "independent SEA verifier rejects a false trace or omitted residue");
        }
    }

    private static void CheckAtkinPrimeDivisors()
    {
        foreach (int value in Enumerable.Range(0, 2049).Concat([65535, 65537, 99991, 99999]))
        {
            List<int> expected = [];
            for (int candidate = 2; candidate <= value; ++candidate)
            {
                if (value % candidate != 0) continue;
                bool prime = true;
                for (int divisor = 2; divisor < candidate; ++divisor)
                    if (candidate % divisor == 0) { prime = false; break; }
                if (prime) expected.Add(candidate);
            }
            Check(SeaAtkin.PrimeDivisors(value).SequenceEqual(expected),
                "Atkin trial factor scan agrees with direct divisor enumeration");
        }
    }

    private static void CheckAtkinDegreeController()
    {
        foreach ((int p, int ell) in new[] { (5, 3), (3, 5) })
        {
            int count = 1;
            for (int i = 0; i <= ell; ++i) count *= p;
            for (int code = 0; code < count; ++code)
            {
                BigInteger[] monic = new BigInteger[ell + 2];
                int remaining = code;
                for (int i = 0; i <= ell; ++i)
                {
                    monic[i] = remaining % p;
                    remaining /= p;
                }
                monic[^1] = 1;
                int[]? degrees = SeaSmallPrime.FactorDegreesSquarefree(monic, p);
                int? expected = degrees is { Length: > 0 } && degrees[0] > 1 &&
                    degrees.All(degree => degree == degrees[0]) &&
                    (ell + 1) % degrees[0] == 0 ? degrees[0] : null;
                Check(SeaAtkin.EqualFactorDegree(monic, p, ell) == expected,
                    "Atkin equal-degree scan agrees with independent Frobenius orbits");
            }
        }
    }

    internal static void CheckSchoofOddPrefix()
    {
        for (int value = 0; value < 1000; value++)
            Check(SchoofPrimes.TrialPrime(value) == Set5.Arithmetic.IsProbablePrime(value),
                "exact auxiliary primality agrees with the reference route");
        foreach (int field in new[] { 5, 7, 11, 101 })
        {
            foreach ((int a, int b) in new[] { (0, 1), (1, 1), (2, 3) })
            {
                if ((4 * a * a * a + 27 * b * b) % field == 0) continue;
                int exact = 1;
                for (int x = 0; x < field; x++)
                    for (int y = 0; y < field; y++)
                        if (NumberTheory.Mod(y * y - (x * x * x + a * x + b), field) == 0)
                            exact++;
                Check(Schoof.CountOdd(a, b, field).Order == exact,
                    "odd-prime source counter agrees with exhaustive point enumeration");
            }
        }
        TorsionRing signed = new(11, 2, 2, [2, 8, 1], [3, 1]);
        TorsionRing[] signedFactors = signed.Split(new([10, 1], []));
        Check(signedFactors.Length == 2 &&
            signedFactors.All(child => child.Y.TimesY.Length == 0) &&
            signedFactors.Select(child => child.Y.Constant.Single())
                .Order().SequenceEqual(new BigInteger[] { 4, 5 }),
            "signed-root factor children reduce inherited y per modulus");
        BigInteger bound = 2 * OrderCertificates.IntegerSqrt(Curves.Field) + 2;
        int[] primes = SchoofPrimes.SelectOdd(Curves.Field, bound);
        BigInteger modulus = primes.Aggregate(BigInteger.One, (product, prime) => product * prime);
        Check(modulus > 2 * bound && modulus / primes[^1] <= 2 * bound &&
            primes.All(prime => prime > 2 && prime != Curves.Field && SchoofPrimes.TrialPrime(prime)) &&
            primes.Distinct().Count() == primes.Length && primes.Length <= (2 * bound).GetBitLength(),
            "exact published-field prefix stops at its first sufficient CRT width");
    }

    private static void CheckDivisionPolynomials()
    {
        foreach (int prime in new[] { 5, 7, 11, 101, 1009 })
            foreach ((int a, int b) in new[] { (0, 0), (0, 1), (2, 3), (-2, -3) })
            {
                DivisionPolynomials polynomials = new(prime, a, b);
                for (int index = 1; index <= 29; index += 2)
                    Check(polynomials.Odd(index).SequenceEqual(polynomials.OddDivisionFree(index)),
                        $"tagged and division-free psi_{index} over F_{prime}");
            }
        Check(SeaElkies.KernelDividesDivisionPolynomial(0, 1, 101, 3, [0, 1]) &&
            !SeaElkies.KernelDividesDivisionPolynomial(0, 1, 101, 3, [1, 1]),
            "full odd-division factor reconstruction accepts x and rejects x+1");
        Check(SeaElkies.CheckedKernelEigenvalue(0, 1, 101, 3, [0, 1]) == 1 &&
            SeaElkies.CheckedKernelEigenvalue(0, 1, 101, 3, [1, 1]) is null,
            "certified derivative and cubic units accept the 3-torsion kernel");
        Check(SeaElkies.TraceResidue(1, 1, 5, 3) is null &&
            SeaElkies.TraceResidue(1, 1, 7, 5) is null &&
            SeaElkies.TraceResidue(1, 1, 11, 13) is null,
            "unproved small-characteristic Elkies cases defer to exact Schoof");
        Check(new[] { 5, 7 }.All(field =>
            SeaPointCount.Count(1, 1, field,
                verifyObservations: false).Observations.All(item => item.Method == "schoof")),
            "small-characteristic SEA controller uses exact Schoof residues");
        SeaElkies.Residue? general = SeaElkies.TraceResidue(1, 1, 1009, 11);
        int order = 1;
        for (int x = 0; x < 1009; x++)
        {
            int rhs = (int)NumberTheory.Mod((BigInteger)x * x * x + x + 1, 1009);
            int symbol = PrimeField.LegendreManual(rhs, 1009);
            order += symbol == 0 ? 1 : symbol == 1 ? 2 : 0;
        }
        Check(general is not null &&
            general.Trace == (int)NumberTheory.Mod(1010 - order, 11) &&
            SeaElkies.KernelDividesDivisionPolynomial(1, 1, 1009, 11, general.Kernel) &&
            SeaElkies.VeluTargetFromKernel(1, 1, general.Kernel, 1009) ==
                (general.TargetA, general.TargetB, general.CoordinateSum),
            "general eta-selected Elkies residue matches independent point count");
    }
    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException("Set 8 failed: " + label);
    }

    internal static void CheckTruncatedOracleDeltaCache()
    {
        byte[] key = Solution8_63.Key, nonce = Solution8_63.Nonce;
        GcmPacket baseline = ManualGcm.Encrypt(key, nonce,
            new byte[16 * Solution8_64.MessageBlocks], [1, 2, 3], tagBits: 32);
        GcmPacket shortBaseline = ManualGcm.Encrypt(key, nonce,
            new byte[16], [1, 2, 3], tagBits: 32);
        bool rejectedShort = false;
        try { _ = new TruncatedTagOracle(key, shortBaseline); }
        catch (ArgumentException) { rejectedShort = true; }
        Check(rejectedShort, "truncated oracle rejects a baseline shorter than 2^17 blocks");
        TruncatedTagOracle oracle = new(key, baseline);
        TruncatedTagOracle manualOracle = new(key, baseline, manualCache: true);
        UInt128 h = ManualGcm.AuthenticationKey(key);
        UInt128[] effects = Solution8_64.VariableMaps()
            .Select(mapping => BinaryMatrix.Apply(mapping, h)).ToArray();
        BigInteger[] basis = Enumerable.Range(0, 5)
            .Select(index => (BigInteger.One << index) | (BigInteger.One << (512 + 128 * index)))
            .ToArray();
        BigInteger tweak = 0;
        for (int selection = 1; selection < 1 << basis.Length; selection++)
        {
            int bit = BitOperations.TrailingZeroCount((uint)selection);
            tweak ^= basis[bit];
            UInt128 expected = 0;
            BigInteger remaining = tweak;
            for (int index = 0; remaining > 0; index++, remaining >>= 1)
                if (!remaining.IsEven)
                    expected ^= effects[index];
            bool expectedAccepted = (uint)expected == 0;
            Check(oracle.Accepts(tweak) == expectedAccepted &&
                manualOracle.Accepts(tweak) == expectedAccepted,
                "both cached oracle routes match stateless field effect");
        }
        bool fastRejected = false, manualRejected = false;
        try { oracle.Accepts(BigInteger.Zero); }
        catch (ArgumentException) { fastRejected = true; }
        try { manualOracle.Accepts(BigInteger.Zero); }
        catch (ArgumentException) { manualRejected = true; }
        Check(fastRejected && manualRejected && oracle.Queries == 31 && manualOracle.Queries == 31,
            "invalid tweak leaves both truncated-tag oracle states unchanged");
        BigInteger jump = (BigInteger.One << 2175) | (BigInteger.One << 128) | 17;
        UInt128 jumpEffect = effects[0] ^ effects[4] ^ effects[128] ^ effects[2175];
        Check(oracle.Accepts(jump) == ((uint)jumpEffect == 0) &&
            manualOracle.Accepts(jump) == ((uint)jumpEffect == 0) &&
            oracle.Queries == 32 && manualOracle.Queries == 32,
            "non-Gray tweak recomputes its cached effect correctly");
        GcmPacket candidate = new(baseline.Nonce,
            Solution8_64.ApplyTweak(baseline.Ciphertext, jump),
            baseline.Aad, baseline.Tag);
        Check(oracle.Authenticate(candidate) == ((uint)jumpEffect == 0),
            "cached effect agrees with full GCM authentication and associated data");
        BigInteger rolling = jump;
        for (int bit = 0; bit < 257; bit++)
        {
            rolling ^= BigInteger.One << bit;
            Check(oracle.Accepts(rolling) == manualOracle.Accepts(rolling),
                "manual cache agrees after 256-entry eviction");
        }
        Check(oracle.Queries == 289 && manualOracle.Queries == 289,
            "both cache routes count the same queries");
    }

    internal static void CheckP256CarryFault()
    {
        BigInteger p = P256CarryFault.Prime, gap = P256CarryFault.Gap;
        Check(p + gap == P256CarryFault.LimbModulus &&
            gap * (BigInteger.One << 32) < p && p < gap * (BigInteger.One << 33),
            "PARIS256 P-256 carry interval");
        Check(P256CarryFault.VulnerableSubtract(0, 0) == p &&
            P256CarryFault.VulnerableSubtract(gap - 1, 0) == P256CarryFault.LimbModulus - 1 &&
            P256CarryFault.VulnerableSubtract(gap, 0) == gap,
            "PARIS256 exact fault boundary");
        Check(P256CarryFault.AssemblyLimbTrace(0, 0).CorrectedLimbs.SequenceEqual(
            new ulong[] { 0xFFFFFFFFFFFFFFFFUL, 0x00000000FFFFFFFFUL,
                0, 0xFFFFFFFF00000001UL }),
            "PARIS256 published P-256 correction limbs");
        BigInteger[] values =
            [0, 1,
                .. new[] { 64, 128, 192, 224 }.SelectMany(width =>
                    new[] { -1, 0, 1 }.Select(offset => (BigInteger.One << width) + offset)),
                gap - 1, gap, gap + 1, p - gap - 1, p - gap, p - 2, p - 1];
        foreach (BigInteger a in values)
            foreach (BigInteger b in values)
            {
                BigInteger correct = P256CarryFault.ReducedSubtract(a, b);
                BigInteger vulnerable = P256CarryFault.VulnerableSubtract(a, b);
                P256SubtractionTrace trace = P256CarryFault.AssemblyTrace(a, b);
                P256LimbSubtractionTrace registers = P256CarryFault.AssemblyLimbTrace(a, b);
                Check(correct >= 0 && correct < p && vulnerable >= 0 &&
                    vulnerable < P256CarryFault.LimbModulus && vulnerable % p == correct &&
                    (vulnerable >= p) == P256CarryFault.Triggered(a, b),
                    "PARIS256 subtraction residue and noncanonical output");
                Check(trace.Output == vulnerable &&
                    trace.WrappedDifference == NumberTheory.Mod(a - b, P256CarryFault.LimbModulus) &&
                    trace.Borrow == (a < b) &&
                    trace.CorrectionSum == trace.WrappedDifference + p &&
                    trace.Carry == (trace.CorrectionSum >= P256CarryFault.LimbModulus) &&
                    trace.CorrectedWord == trace.CorrectionSum % P256CarryFault.LimbModulus &&
                    trace.SelectorRegister ==
                    ((trace.Borrow ? P256CarryFault.RegisterModulus - 1 : BigInteger.Zero) +
                    (trace.Carry ? 1 : 0)) % P256CarryFault.RegisterModulus &&
                    (!trace.Borrow && !trace.Carry) == (vulnerable >= p),
                    "PARIS256 subtraction borrow/carry/selector trace");
                Check(registers.DifferenceLimbs.Select((word, index) =>
                        (BigInteger)word << (64 * index))
                        .Aggregate(BigInteger.Zero, (sum, word) => sum + word) ==
                        trace.WrappedDifference &&
                    registers.CorrectedLimbs.Select((word, index) =>
                            (BigInteger)word << (64 * index))
                        .Aggregate(BigInteger.Zero, (sum, word) => sum + word) ==
                        trace.CorrectedWord &&
                    registers.Borrows[^1] == trace.Borrow &&
                    registers.Carries[^1] == trace.Carry &&
                    registers.SelectorRegister == trace.SelectorRegister &&
                    registers.Output == trace.Output,
                    "PARIS256 four-limb instruction parity");
            }
        BigInteger limb = P256CarryFault.LimbModulus;
        BigInteger low = (gap - 1) / 2, high = (gap + 1) / 2;
        foreach (BigInteger value in new BigInteger[]
            { 0, 1, p / 2, p - 1, p, p + low, p + high, limb - 1 })
        {
            P256InlineDoubleTrace trace = P256CarryFault.AssemblyInlineDouble(value);
            BigInteger doubled = 2 * value;
            BigInteger expected = doubled < p ? doubled : (doubled - p) % limb;
            Check(trace.WrappedDouble == doubled % limb &&
                trace.Carry == (doubled >= limb) &&
                trace.AttemptedSubtraction ==
                    NumberTheory.Mod(trace.WrappedDouble - p, limb) &&
                trace.Borrow == (doubled < p) && trace.Output == expected &&
                (value >= p || trace.Output == doubled % p),
                "PARIS256 inline doubling instruction parity");
        }
        Check(P256CarryFault.VulnerableSubtract(low, 0) == p + low &&
            P256CarryFault.VulnerableSubtract(high, 0) == p + high &&
            P256CarryFault.AssemblyInlineDouble(p + low).Output == p + 2 * low &&
            P256CarryFault.AssemblyInlineDouble(p + high).Output == 2 * high - gap &&
            (2 * high - gap) % p != (2 * high) % p,
            "PARIS256 noncanonical doubling loses the upper-half carry");
        foreach ((BigInteger a, BigInteger b) in new (BigInteger, BigInteger)[]
            { (p, 0), (0, p), (limb - 1, p), (p, limb - 1), (limb - 1, limb - 1) })
        {
            P256SubtractionTrace aggregate = P256CarryFault.AssemblyTraceRaw(a, b);
            Check(aggregate.Output == P256CarryFault.AssemblyLimbTraceRaw(a, b).Output &&
                P256CarryFault.PatchedSubtractRaw(a, b) ==
                    (a < b ? aggregate.CorrectedWord : aggregate.WrappedDifference),
                "PARIS256 raw-limb subtraction routes");
        }
        using JsonDocument receipt = JsonDocument.Parse(File.ReadAllText(
            ChallengeData.PathTo("paris256-go-regression.json")));
        JsonElement root = receipt.RootElement;
        static BigInteger Hex(JsonElement source, string name) =>
            new(Convert.FromHexString(source.GetProperty(name).GetString()!),
                isUnsigned: true, isBigEndian: true);
        BigInteger left = Hex(root, "trigger_left_hex");
        BigInteger right = Hex(root, "trigger_right_hex");
        BigInteger difference = left - right;
        BigInteger vulnerableY = Hex(root, "vulnerable_y_hex");
        BigInteger patchedY = Hex(root, "patched_y_hex");
        Check(root.GetProperty("trigger_call").GetInt32() == 870 &&
            root.GetProperty("first_field_divergence_call").GetInt32() == 872 &&
            right <= left && left < p && difference < gap && 2 * difference >= gap &&
            P256CarryFault.AssemblyTraceRaw(left, right).Output == vulnerableY &&
            P256CarryFault.AssemblyLimbTraceRaw(left, right).Output == vulnerableY &&
            P256CarryFault.PatchedSubtractRaw(left, right) == patchedY &&
            vulnerableY == Hex(root, "next_double_y_vulnerable_hex") &&
            patchedY == Hex(root, "next_double_y_patched_hex") &&
            P256CarryFault.AssemblyInlineDouble(vulnerableY).Output ==
                Hex(root, "vulnerable_inline_hex") &&
            P256CarryFault.AssemblyInlineDouble(patchedY).Output ==
                Hex(root, "patched_inline_hex") &&
            Hex(root, "vulnerable_inline_hex") % p !=
                Hex(root, "patched_inline_hex") % p,
            "PARIS256 historical call-870 source propagation receipt");
    }

    internal static void CheckP256Booth()
    {
        for (int window = 0; window < 64; window++)
        {
            int digit = P256Booth.SignedWindow(window);
            Check(digit == P256Booth.SignedWindowSource(window) &&
                digit is >= -16 and <= 16,
                "PARIS256 five-bit Booth decoder parity");
        }
        Check(P256Booth.SignedWindow(31) == 16 &&
            P256Booth.SignedWindow(32) == -16 &&
            P256Booth.SignedWindow(63) == 0,
            "PARIS256 signed-window boundaries");
        BigInteger[] scalars =
            [0, 1, 15, 16, 17, 31, 32, 63, BigInteger.One << 255,
                (BigInteger.One << 256) - 1,
                .. new[] { 64, 128, 192 }.SelectMany(width =>
                    new[] { -1, 0, 1 }.Select(offset => (BigInteger.One << width) + offset)),
                .. Enumerable.Range(0, 64).Select(index =>
                    (BigInteger)index * 0x9E3779B97F4A7C15UL % (BigInteger.One << 256))];
        foreach (BigInteger scalar in scalars)
        {
            int[] digits = P256Booth.SignedWindows(scalar);
            Check(digits.Length == 52 && P256Booth.Reconstruct(digits) == scalar &&
                P256Booth.Go181Windows(scalar).SequenceEqual(digits.Reverse()),
                "PARIS256 signed-window reconstruction");
        }
        Check(P256Booth.Curve.Contains(P256Booth.Generator) &&
            P256Booth.Curve.Scale(P256Booth.Generator, P256Booth.Order) is null,
            "PARIS256 P-256 generator and order");
        EcPoint? doubled = P256Booth.Curve.Scale(P256Booth.Generator, 2);
        foreach (EcPoint point in new[] { P256Booth.Generator, doubled!.Value })
            foreach (BigInteger scalar in new BigInteger[]
                { 0, 1, 16, 31, P256Booth.Order - 1, P256Booth.Order })
                Check(P256Booth.MultiplySigned(point, scalar) ==
                    P256Booth.Curve.Scale(point, scalar),
                    "PARIS256 P-256 signed-window group schedule");
        // Wycheproof ECDH P-256 tcId 330–331, tagged CVE-2017-8932.
        (string Public, string Private, string SharedX)[] wycheproof =
        [
            ("04023819813ac969847059028ea88a1f30dfbcde03fc791d3a252c6b41211882ea" +
             "f93e4ae433cc12cf2a43fc0ef26400c0e125508224cdb649380f25479148a4ad",
             "2a265f8bcbdcaf94d58519141e578124cb40d64a501fba9c11847b28965bc737",
             "4d4de80f1534850d261075997e3049321a0864082d24a917863366c0724f5ae3"),
            ("04cc11887b2d66cbae8f4d306627192522932146b42f01d3c6f92bd5c8ba739b06" +
             "a2f08a029cd06b46183085bae9248b0ed15b70280c7ef13a457f5af382426031",
             "313f72ff9fe811bf573176231b286a3bdb6f1b14e05c40146590727a71c3bccd",
             "831c3f6b5f762d2f461901577af41354ac5f228c2591f84f8a6e51e2e3f17991"),
        ];
        foreach ((string publicHex, string privateHex, string sharedXHex) in wycheproof)
        {
            byte[] encoding = Convert.FromHexString(publicHex);
            Check(encoding.Length == 65 && encoding[0] == 4,
                "PARIS256 Wycheproof uncompressed point encoding");
            EcPoint point = new(
                new BigInteger(encoding.AsSpan(1, 32), isUnsigned: true, isBigEndian: true),
                new BigInteger(encoding.AsSpan(33, 32), isUnsigned: true, isBigEndian: true));
            BigInteger scalar = new(Convert.FromHexString(privateHex),
                isUnsigned: true, isBigEndian: true);
            BigInteger expectedX = new(Convert.FromHexString(sharedXHex),
                isUnsigned: true, isBigEndian: true);
            EcPoint? signed = P256Booth.MultiplySigned(point, scalar);
            Check(P256Booth.Curve.Contains(point) && signed is not null &&
                signed == P256Booth.Curve.Scale(point, scalar) &&
                signed.Value.X == expectedX,
                "PARIS256 Wycheproof CVE-2017-8932 P-256 reference output");
        }
    }

    private static void CheckFaultSha256Routes()
    {
        Check(Solution8_66.Solve(manual: true) == Solution8_66.Solve(),
            "fault recovery manual/reference SHA-256 routes");
        Check(Solution8_66.Fault(null, null) == Solution8_66.Fault(null, null, manual: true),
            "fault SHA-256 infinity encoding");
        foreach (int x in new[] { 2, 17, 72, 214, 294, 1024 })
        {
            EcPoint? point = Curves.Weierstrass.PointFromX(x);
            if (point is null) continue;
            EcPoint? doubled = Curves.Weierstrass.Add(point, point);
            Check(Solution8_66.Fault(point, point) ==
                    Solution8_66.Fault(point, point, manual: true) &&
                Solution8_66.Fault(doubled, point) ==
                    Solution8_66.Fault(doubled, point, manual: true),
                "fault SHA-256 manual/reference parity");
        }
    }

    private static void CheckGcmHalfBlockLengthExtension()
    {
        byte[] oldOfficial = ManualGcm.LengthBlock(0, 16 * Solution8_64.MessageBlocks - 8);
        byte[] newOfficial = ManualGcm.LengthBlock(0, 16 * Solution8_64.MessageBlocks);
        byte[] encodedDelta = new byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(encodedDelta.AsSpan(8), 0x1FFFFC0);
        Check(BinaryPrimitives.ReadUInt64BigEndian(oldOfficial.AsSpan(8)) == 0xFFFFC0 &&
            BinaryPrimitives.ReadUInt64BigEndian(newOfficial.AsSpan(8)) == 0x1000000 &&
            (Gf128.FromBlock(oldOfficial) ^ Gf128.FromBlock(newOfficial)) ==
                Gf128.FromBlock(encodedDelta),
            "official GCM length words and polynomial delta");
        foreach (int count in new[] { 1, 2, 17 })
        {
            byte[] original = Enumerable.Range(0, 16 * count - 8)
                .Select(index => (byte)((index * 37 + 11) & 0xFF)).ToArray();
            byte[] extended = [.. original, .. new byte[8]];
            UInt128 delta = Gf128.FromBlock(ManualGcm.LengthBlock(0, original.Length)) ^
                Gf128.FromBlock(ManualGcm.LengthBlock(0, extended.Length));
            foreach (UInt128 h in new UInt128[]
                { 0, 1, ((UInt128)0x61651FEA6B5832B9UL << 64) | 0x44E598A795A299F6UL })
                Check((ManualGcm.GHash(h, [], original) ^ ManualGcm.GHash(h, [], extended)) ==
                    Gf128.Multiply(delta, h),
                    "GCM zero-extended half block changes only the length term");
        }
    }

    private static void CheckMontgomeryBoundaries()
    {
        BigInteger order = Curves.BaseOrder;
        BigInteger[] scalars =
        [
            BigInteger.Zero, BigInteger.One, Solution8_60.AttackModulus,
            order - 1, order, order + 1,
            2 * order - 1, 2 * order, 2 * order + 1,
            (BigInteger.One << 128) - 1,
        ];
        foreach (BigInteger scalar in scalars)
        {
            EcPoint? point = Curves.Weierstrass.Scale(Curves.BasePoint, scalar);
            BigInteger expected = point is null ? BigInteger.Zero :
                NumberTheory.Mod(point.Value.X - 178, Curves.Field);
            Check(Curves.Ladder(4, scalar) == expected,
                $"Montgomery ladder at scalar {scalar}");
        }

        BigInteger prime = Curves.Field;
        BigInteger twistOrder = 2 * prime + 2 - Curves.CurveOrder;
        WeierstrassCurve twist = new(prime,
            NumberTheory.Mod(-95051 * 4, prime),
            NumberTheory.Mod(11279326 * 8, prime));
        BigInteger twistU = 2;
        while (twistU < 100 && Curves.IsCurveCoordinate(twistU)) twistU++;
        Check(twistU < 100, "small off-curve Montgomery coordinate");
        EcPoint? twistBase = twist.PointFromX(2 * (twistU + 178));
        Check(twistBase is not null, "off-curve coordinate lifts on the scaled twist");
        BigInteger inverseTwo = NumberTheory.Inverse(2, prime);
        IEnumerable<BigInteger> twistScalars = Enumerable.Range(0, 33)
            .Select(value => new BigInteger(value))
            .Concat([twistOrder - 1, twistOrder, twistOrder + 1,
                (BigInteger.One << 128) - 1]);
        foreach (BigInteger scalar in twistScalars)
        {
            EcPoint? point = twist.Scale(twistBase, scalar);
            BigInteger expected = point is null ? BigInteger.Zero :
                NumberTheory.Mod(point.Value.X * inverseTwo - 178, prime);
            Check(Curves.Ladder(twistU, scalar) == expected,
                $"Montgomery twist ladder at scalar {scalar}");
        }
    }

    private static bool RejectsZeroPolynomial()
    {
        try
        {
            Gf128.LinearRoots([]);
            return false;
        }
        catch (ArgumentException)
        {
            return true;
        }
    }

    private static UInt128[] Product(params UInt128[][] factors) =>
        factors.Aggregate(new UInt128[] { 1 }, Gf128.MultiplyPoly);

    private static UInt128 NextWord(Random source)
    {
        Span<byte> bytes = stackalloc byte[16];
        source.NextBytes(bytes);
        return BinaryPrimitives.ReadUInt128LittleEndian(bytes);
    }

    private static void CheckPolynomialDivision()
    {
        Random random = new(0x6363);
        static UInt128[] RandomPolynomial(Random source, int degree) =>
            Enumerable.Range(0, degree).Select(_ => NextWord(source))
                .Append(NextWord(source) | 1).ToArray();

        for (int dividendDegree = 0; dividendDegree < 8; dividendDegree++)
            for (int divisorDegree = 0; divisorDegree < dividendDegree + 2; divisorDegree++)
            {
                UInt128[] dividend = RandomPolynomial(random, dividendDegree);
                UInt128[] divisor = RandomPolynomial(random, divisorDegree);
                var (quotient, remainder) = Gf128.DivRem(dividend, divisor);
                UInt128[] reconstructed = Gf128.Add(Gf128.MultiplyPoly(quotient, divisor), remainder);
                Check(reconstructed.SequenceEqual(dividend) && remainder.Length < divisor.Length,
                    "GF(2^128) polynomial Euclidean division");
            }
    }

    private static void CheckPolynomialGcd()
    {
        Random random = new(0x6364);
        for (int degree = 0; degree < 8; degree++)
        {
            UInt128[] shared = Enumerable.Range(0, degree)
                .Select(_ => NextWord(random)).Append((UInt128)1).ToArray();
            UInt128[] left = Gf128.MultiplyPoly(shared, [1, 1]);
            UInt128[] right = Gf128.MultiplyPoly(shared, [2, 1]);
            Check(Gf128.Gcd(left, right).SequenceEqual(shared),
                "GF(2^128) monic polynomial gcd");
        }
    }

    internal static void CheckPolynomialFactorization()
    {
        for (int degree = 0; degree <= 4; degree++)
        {
            int width = checked(Gf128.FieldBits * degree);
            Check(Gf128.CubicExponent(degree) == ((BigInteger.One << width) - 1) / 3,
                "division-free cubic exponent");
        }
        UInt128[] linear = [0x1234, 1];
        foreach (int multiplicity in new[] { 2, 3, 4, 6, 7 })
        {
            UInt128[] polynomial = Product(Enumerable.Repeat(linear, multiplicity).ToArray());
            PolynomialFactor[] layers = Gf128.SquareFreeDecomposition(polynomial);
            Check(Gf128.SquareFreePart(polynomial).SequenceEqual(linear) &&
                layers.Length == 1 && layers[0].Multiplicity == multiplicity &&
                layers[0].Coefficients.SequenceEqual(linear), "square-free multiplicity layers");
        }
        UInt128 top = (UInt128)1 << 127;
        UInt128 trace = 0, term = top;
        for (int step = 0; step < Gf128.FieldBits; step++)
        {
            trace ^= term;
            term = Gf128.Multiply(term, term);
        }
        Check(trace == 1, "quadratic trace-one coefficient");
        UInt128[] first = [top, 1, 1], second = [top ^ 1, 1, 1], root = [7, 1];
        Check(Gf128.IsIrreducible(first) && Gf128.IsIrreducible(second), "irreducible quadratics");
        foreach (UInt128[] value in new UInt128[][]
            { root, first, second, Product([7, 1], [9, 1]), [1, 1, 0, 1] })
            Check(Gf128.IsIrreducible(value, manualControls: true) ==
                Gf128.IsIrreducible(value), "manual and set Rabin targets agree");
        UInt128[] input = Product([5], root, root, root, first, first, second);
        PolynomialFactorization result = Gf128.FactorPolynomial(input);
        PolynomialFactorization manual = Gf128.FactorPolynomial(input, manualSort: true);
        Check(manual.LeadingCoefficient == result.LeadingCoefficient &&
            manual.Factors.Length == result.Factors.Length &&
            manual.Factors.Zip(result.Factors).All(pair =>
                pair.First.Multiplicity == pair.Second.Multiplicity &&
                pair.First.Coefficients.SequenceEqual(pair.Second.Coefficients)) &&
            Gf128.LinearRoots(input, manualSort: true).SequenceEqual(Gf128.LinearRoots(input)),
            "manual and library factor ordering agree");
        Check(result.LeadingCoefficient == 5 && result.Factors.Length == 3 &&
            result.Reconstruct().SequenceEqual(input) &&
            Gf128.CertifiesFactorization(input, result) &&
            Gf128.CertifiesFactorization(input, manual, manualControls: true),
            "full polynomial reconstruction");
        UInt128[] smallLinear = [7, 1];
        PolynomialFactorization extraZero = new(1,
            [new(smallLinear, 1), new([9, 1], 0)]);
        PolynomialFactorization trailingZero = new(1,
            [new([7, 1, 0], 1)]);
        UInt128[] reducibleProduct = Product([7, 1], [9, 1]);
        PolynomialFactorization unsplit = new(1,
            [new(reducibleProduct, 1)]);
        UInt128 reciprocal = Gf128.Inverse(2);
        PolynomialFactorization nonmonic = new(1,
            [new([Gf128.Multiply(7, 2), 2], 1),
                new([Gf128.Multiply(9, reciprocal), reciprocal], 1)]);
        Check(extraZero.Reconstruct().SequenceEqual(smallLinear) &&
            trailingZero.Reconstruct().SequenceEqual(smallLinear) &&
            nonmonic.Reconstruct().SequenceEqual(reducibleProduct) &&
            !Gf128.CertifiesFactorization(smallLinear, extraZero) &&
            !Gf128.CertifiesFactorization(smallLinear, trailingZero) &&
            !Gf128.CertifiesFactorization(reducibleProduct, nonmonic) &&
            !Gf128.CertifiesFactorization(reducibleProduct, unsplit),
            "factor certificate rejects malformed product-preserving lists");
        Check(!Gf128.CertifiesFactorization(smallLinear,
                new(1, [new(smallLinear, int.MaxValue)])) &&
            !Gf128.CertifiesFactorization(smallLinear,
                new(1, [new([1], int.MaxValue)])) &&
            !Gf128.CertifiesFactorization(smallLinear,
                new(1, [new([7, 0, 0, 0, 1], int.MaxValue)])),
            "factor certificate rejects impossible multiplicity before reconstruction");
        UInt128[][] expected = [root, first, second];
        int[] multiplicities = [3, 2, 1];
        Check(result.Factors.Select((factor, index) =>
            factor.Coefficients.SequenceEqual(expected[index]) &&
            factor.Multiplicity == multiplicities[index]).All(match => match),
            "nonlinear factors and multiplicities");
        Check(Gf128.LinearRoots(input).SequenceEqual(new UInt128[] { 7 }),
            "linear roots alongside nonlinear repeated factors");
        var groups = Gf128.DistinctDegreeFactorization(Product(root, first, second));
        Check(groups.Length == 2 && groups[0].Degree == 1 && groups[1].Degree == 2 &&
            groups[0].Polynomial.SequenceEqual(root) &&
            groups[1].Polynomial.SequenceEqual(Product(first, second)), "distinct-degree groups");
        Check(Gf128.FactorPolynomial([9, 0, 0]).Reconstruct().SequenceEqual(new UInt128[] { 9 }),
            "constant polynomial factorization");
        Check(Gf128.PowMod([0, 1], 0, [1, 0]).Length == 0,
            "zero quotient-ring identity with trailing zero");
        UInt128[] cubicA = [1, 1, 0, 1], cubicB = [1, 0, 1, 1];
        Check(Gf128.IsIrreducible(cubicA) && Gf128.IsIrreducible(cubicB),
            "irreducible cubics");
        PolynomialFactorization cubics = Gf128.FactorPolynomial(Product(cubicA, cubicB));
        Check(cubics.Factors.Length == 2 &&
            cubics.Factors[0].Coefficients.SequenceEqual(cubicB) &&
            cubics.Factors[1].Coefficients.SequenceEqual(cubicA),
            "equal-degree cubic factorization");
    }
}
