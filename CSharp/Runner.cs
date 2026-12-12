using System.Text.Json;
using System.Numerics;
using System.Diagnostics;
using Cryptopals.Set1;
using Cryptopals.Set2;
using Cryptopals.Set3;
using Cryptopals.Set4;
using Cryptopals.Set5;
using Cryptopals.Set6;
using Cryptopals.Set7;
using Cryptopals.Set8;

namespace Cryptopals;

internal sealed record Challenge(string Episode, Func<bool> Verify, Action Print,
    bool Completed = true);
internal sealed record ChallengeSet(int Number, Challenge[] Challenges, Action Check, Func<object> Report);

internal static class ReviewedRunner
{
    private static readonly ChallengeSet[] Sets = [Set1Runner.Definition, Set2Runner.Definition, Set3Runner.Definition, Set4Runner.Definition, Set5Runner.Definition, Set6Runner.Definition, Set7Runner.Definition, Set8Runner.Definition];

    public static int Run(string[] args)
    {
        if (args.Length > 0 && args[0].StartsWith("--timing-", StringComparison.Ordinal))
            return TimingHttp.Run(args);
        if (args.Length > 0 && args[0] == "--md4-source-interop")
            return Md4SourceInterop.Run(args[1..]);
        if (args.Length > 0 && args[0] == "--benchmark-rc4-56")
            return Benchmark56.Run(args[1..]);
        if (args.Length > 0 && args[0] == "--run-rc4-56")
            return ReferenceRun56.Run(args[1..]);
        if (args.Length > 0 && args[0] == "--calibrate-rc4-56")
            return MomentCalibration56.Run(args[1..]);
        if (args is ["--schoof-exact-checks"])
        {
            Set8Checks.CheckSchoofOddPrefix();
            Console.WriteLine("Exact auxiliary-prime and odd-prefix point-count checks passed.");
            return 0;
        }
        if (args is ["--eta-routes-check"])
        {
            Set8Checks.CheckEtaModularRoutes();
            Console.WriteLine("Integer and direct-field eta relation routes agree.");
            return 0;
        }
        if (args is ["--twist-mac-check"])
        {
            if (!Solution8_60.ManualMacFixture())
                throw new InvalidOperationException("Manual twist transcript MAC disagrees with SHA/HMAC.");
            Console.WriteLine("Manual and platform twist transcript MAC routes agree.");
            return 0;
        }
        if (args is ["--lll62-trace"])
        {
            var (steps, reduced) = Solution8_62.TraceFixture();
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                steps = steps.Select(step => new object[]
                {
                    step.IsSwap ? "S" : "R", step.Row, step.Previous,
                    step.Multiple.ToString()
                }).ToArray(),
                reduced = reduced.Select(row => row.Select(value => value.ToString()).ToArray()).ToArray()
            }));
            return 0;
        }
        if (args is ["--gcm64-fallback-check"])
        {
            if (!Solution8_64.FallbackWindowFixture())
                throw new InvalidOperationException("GCM 64 progress fallback failed.");
            Console.WriteLine("GCM 64 sixteen-bit progress fallback passed.");
            return 0;
        }
        if (args is ["--gcm63-factor-check"])
        {
            Set8Checks.CheckPolynomialFactorization();
            Console.WriteLine("GCM 63 factor certificates passed.");
            return 0;
        }
        if (args is ["--gcm64-cache-check"])
        {
            Set8Checks.CheckTruncatedOracleDeltaCache();
            Console.WriteLine("GCM 64 manual and dictionary cache routes passed.");
            return 0;
        }
        if (args is ["--gcm64-boundaries-check"])
        {
            if (!Solution8_64.BoundaryWindowFixture())
                throw new InvalidOperationException("GCM 64 boundary windows failed.");
            Console.WriteLine("GCM 64 boundary windows passed.");
            return 0;
        }
        if (args is ["--gcm65-custom-check"])
        {
            if (!Solution8_65.CustomVictimFixture())
                throw new InvalidOperationException("GCM 65 victim-bound fallback failed.");
            Console.WriteLine("GCM 65 victim-bound fallback passed.");
            return 0;
        }
        if (args is ["--fault66-offline-check"])
        {
            if (!Solution8_66.OfflineFallbackFixture())
                throw new InvalidOperationException("Fault 66 offline completion failed.");
            Console.WriteLine("Fault 66 deterministic offline completion passed.");
            return 0;
        }
        if (args is ["--fault66-fixed-framing"])
        {
            Console.WriteLine(Solution8_66.FixedFramingVector());
            return 0;
        }
        if (args is ["--fault66-sampled-candidate"])
        {
            Console.WriteLine(Solution8_66.ScalarCandidateVector());
            return 0;
        }
        if (args is ["--fault66-full-width-controlled"])
        {
            Console.WriteLine(Solution8_66.FullWidthControlledVector());
            return 0;
        }
        if (args is ["--fault66-full-width"] or ["--fault66-full-width", "--manual"])
        {
            BigInteger secret = (Curves.BaseOrder + (BigInteger.One << 124)) / 2;
            bool manual = args.Length == 2;
            EcPoint publicPoint = Curves.Weierstrass.Scale(Curves.BasePoint, secret)
                ?? throw new ArithmeticException("Fixture scalar produced infinity.");
            var stopwatch = Stopwatch.StartNew();
            var oracle = new FaultOracle(secret, Solution8_66.FullWidthBits,
                manual, fixedFraming: true);
            FaultAttackResult result = Solution8_66.RecoverWithScalarCandidates(
                oracle, publicPoint,
                stageProgress: (stage, _) =>
                {
                    if (stage % 10 == 0 || stage == Solution8_66.FullWidthBits - 2)
                        Console.Error.WriteLine($"stage {stage}/123 elapsed={stopwatch.Elapsed.TotalSeconds:F1}s");
                });
            if (result.Recovered != secret || result.UsedOfflineFallback)
                throw new InvalidOperationException("Full-width scalar fixture was not recovered.");
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                challenge = 66,
                route = manual ? "csharp-manual" : "csharp-reference",
                fixture_secret_formula = "(BASE_ORDER + 2^124) // 2",
                secret_bits = Solution8_66.FullWidthBits,
                recovery_stages = Solution8_66.FullWidthBits - 2,
                candidate_points = result.CandidatePoints,
                oracle_queries = result.OracleQueries,
                offline_fallback = result.UsedOfflineFallback,
                elapsed_seconds = Math.Round(stopwatch.Elapsed.TotalSeconds, 3),
                recovered = true,
                limitation = "one functional run; no source-distribution or failure-probability certificate"
            }));
            return 0;
        }
        if (args is ["--fault66-scalar-check"])
        {
            if (!Solution8_66.Challenge66())
                throw new InvalidOperationException("Fault 66 fixed scalar recovery failed.");
            Set8Checks.CheckFault66Alternate();
            Console.WriteLine("Fault 66 fixed and alternate scalar recoveries passed.");
            return 0;
        }
        if (args is ["--p256-carry-check"])
        {
            Set8Checks.CheckP256CarryFault();
            Console.WriteLine("PARIS256 four-limb carry model passed.");
            return 0;
        }
        if (args is ["--p256-booth-check"])
        {
            Set8Checks.CheckP256Booth();
            Console.WriteLine("PARIS256 five-bit Booth recoding passed.");
            return 0;
        }
        if (args is ["--schoof-prefix", var prefixFieldText])
        {
            if (!BigInteger.TryParse(prefixFieldText, out BigInteger prefixField) || prefixField < 5)
                return Usage();
            Console.WriteLine(JsonSerializer.Serialize(SchoofPrimes.SelectOdd(prefixField,
                2 * OrderCertificates.IntegerSqrt(prefixField) + 2)));
            return 0;
        }
        if (args.Length >= 4 && args[0] == "--sea-count")
        {
            string[] options = args[4..];
            if (options.Length > 2 || options.Distinct().Count() != options.Length ||
                options.Any(option => option is not ("--fast" or "--integer")) ||
                !BigInteger.TryParse(args[1], out BigInteger seaField) ||
                !BigInteger.TryParse(args[2], out BigInteger seaA) ||
                !BigInteger.TryParse(args[3], out BigInteger seaB))
                return Usage();
            bool fast = options.Contains("--fast");
            bool integer = options.Contains("--integer");
            SeaCountResult result = SeaPointCount.Count(seaA, seaB, seaField,
                integerRelation: integer,
                progress: item => Console.Error.WriteLine(
                    $"ell={item.Ell}: {item.Method} ({string.Join(",", item.Candidates)})"),
                verifyObservations: !fast);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                field = result.Field.ToString(), a = result.A.ToString(), b = result.B.ToString(),
                order = result.Order.ToString(), trace = result.Trace.ToString(),
                modulus = result.Modulus.ToString(),
                observations = result.Observations.Select(item => new
                {
                    ell = item.Ell, method = item.Method, candidates = item.Candidates,
                    projective_order = item.ProjectiveOrder, diagnostic = item.Diagnostic
                }),
                ordinary_witness = result.OrdinaryWitness is null ? null :
                    new[] { result.OrdinaryWitness.Value.Ell, result.OrdinaryWitness.Value.Residue },
                schoof_refinements = result.SchoofRefinements,
                schoof_cross_checks = result.SchoofCrossChecks,
                matching_work = result.MatchingWork,
                point_attempts = result.PointAttempts,
                certified = !fast, integer_relation = integer
            }));
            return 0;
        }
        if (args is [var countOperation, var countFieldText, var countAText, var countBText] &&
            countOperation is "--schoof-count" or "--schoof-odd")
        {
            if (!BigInteger.TryParse(countFieldText, out BigInteger countField) ||
                !BigInteger.TryParse(countAText, out BigInteger countA) ||
                !BigInteger.TryParse(countBText, out BigInteger countB))
                return Usage();
            Action<int, int> progress = (ell, residue) =>
                Console.Error.WriteLine($"ell={ell}: trace residue {residue}");
            SchoofCount result = countOperation == "--schoof-odd"
                ? Schoof.CountOdd(countA, countB, countField, progress)
                : Schoof.Count(countA, countB, countField, progress);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                field = result.Field.ToString(), a = result.A.ToString(), b = result.B.ToString(),
                order = result.Order.ToString(), trace = result.Trace.ToString(),
                modulus = result.Modulus.ToString(),
                residues = result.Residues.Select(step => new { ell = step.Prime, value = step.Residue })
            }));
            return 0;
        }
        if (args is [var operation, var fieldText, var aText, var bText, var ellText] &&
            operation is "--schoof-residue" or "--schoof-polynomial")
        {
            if (!BigInteger.TryParse(fieldText, out BigInteger field) ||
                !BigInteger.TryParse(aText, out BigInteger a) ||
                !BigInteger.TryParse(bText, out BigInteger b) ||
                !int.TryParse(ellText, out int ell))
                return Usage();
            if (operation == "--schoof-residue")
                Console.WriteLine(Schoof.TraceResidue(a, b, field, ell));
            else
            {
                DivisionPolynomials polynomials = new(field, a, b);
                BigInteger[] tagged = polynomials.Odd(ell);
                BigInteger[] divisionFree = polynomials.OddDivisionFree(ell);
                if (!tagged.SequenceEqual(divisionFree))
                    throw new InvalidOperationException("Division-polynomial routes disagreed.");
                Console.WriteLine(JsonSerializer.Serialize(divisionFree.Select(value => value.ToString())));
            }
            return 0;
        }
        if (args is ["--schoof-residues-full"])
        {
            if (!Schoof.SelfCheckPublishedBaseResidues(full: true,
                progress: (ell, residue) =>
                    Console.WriteLine($"ell={ell}: trace residue {residue}")))
                throw new InvalidOperationException("Published Schoof residues disagreed with the certified order.");
            Console.WriteLine("Published 128-bit Schoof residues passed through ell=59.");
            return 0;
        }
        if (args is ["--schoof-count-base"])
        {
            SchoofCount counted = Schoof.Count(Curves.Weierstrass.A,
                Curves.Weierstrass.B, Curves.Field,
                (ell, residue) => Console.WriteLine($"ell={ell}: trace residue {residue}"));
            if (counted.Order != Curves.CurveOrder)
                throw new InvalidOperationException("Schoof count disagreed with the certified curve order.");
            Console.WriteLine($"Schoof count: {counted.Order}; trace: {counted.Trace}; CRT modulus: {counted.Modulus}");
            return 0;
        }
        ChallengeSet[] selected = Sets;
        if (args.Length >= 2 && args[0] == "--set")
        {
            if (!int.TryParse(args[1], out int number))
                return Usage();
            selected = Sets.Where(set => set.Number == number).ToArray();
            if (selected.Length == 0)
                return Usage();
            args = args[2..];
        }
        Challenge[] challenges = selected.SelectMany(set => set.Challenges).ToArray();
        switch (args)
        {
            case ["--test"]:
                foreach (var set in selected)
                    set.Check();
                return 0;
            case ["--all"]:
                foreach (var challenge in challenges)
                {
                    Verify(challenge);
                    Console.WriteLine(challenge.Completed
                        ? $"{challenge.Episode}: passed"
                        : $"{challenge.Episode}: pending statistical recovery");
                }
                return 0;
            case ["--json"]:
                var report = new Dictionary<string, JsonElement>();
                foreach (var set in selected)
                    foreach (var property in JsonSerializer.SerializeToElement(set.Report()).EnumerateObject())
                        report.Add(property.Name, property.Value);
                Console.WriteLine(JsonSerializer.Serialize(report));
                return 0;
            case []:
                Verify(challenges[0]);
                challenges[0].Print();
                return 0;
            case [var episode]:
                var chosen = Array.Find(challenges, challenge => challenge.Episode == episode);
                if (chosen is null)
                    return Usage();
                Verify(chosen);
                chosen.Print();
                return 0;
            default:
                return Usage();
        }
    }

    private static void Verify(Challenge challenge)
    {
        if (!challenge.Verify())
            throw new InvalidOperationException($"Challenge {challenge.Episode} failed.");
    }

    private static int Usage()
    {
        Console.Error.WriteLine(
            "Usage: dotnet run --project CSharp -- [--set 1|2|3|4|5|6|7|8] " +
            "[1.1 .. 8.66 | --all | --test | --json | " +
            "--benchmark-rc4-56 N | --run-rc4-56 N [max-new-queries] [--workers 1..32] " +
            "[--calibration-result path] | " +
            "--calibrate-rc4-56 N [max-new-queries] [--workers 1..128] | " +
            "--schoof-residue field a b ell | --schoof-polynomial field a b ell | " +
            "--schoof-residues-full | --schoof-count-base | --schoof-prefix field | " +
            "--twist-mac-check | --lll62-trace | --gcm64-fallback-check | " +
            "--gcm63-factor-check | --gcm64-boundaries-check | --gcm64-cache-check | --gcm65-custom-check | " +
            "--fault66-offline-check | --fault66-fixed-framing | --fault66-sampled-candidate | --fault66-full-width-controlled | --p256-carry-check | --p256-booth-check | " +
            "--sea-count field a b [--integer] [--fast] | " +
            "--schoof-count field a b | --schoof-odd field a b | --schoof-exact-checks]");
        return 2;
    }
}
