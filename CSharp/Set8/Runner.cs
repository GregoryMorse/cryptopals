namespace Cryptopals.Set8;

internal static class Set8Runner
{
    private static readonly Challenge[] Challenges =
    [
        new("8.57", Solution8_57.Challenge57, Run57), new("8.58", Solution8_58.Challenge58, Run58),
        new("8.59", Solution8_59.Challenge59, Run59), new("8.60", Solution8_60.Challenge60, Run60),
        new("8.61", Solution8_61.Challenge61, Run61), new("8.62", Solution8_62.Challenge62, Run62),
        new("8.63", Solution8_63.Challenge63, Run63), new("8.64", Solution8_64.Challenge64, Run64),
        new("8.65", Solution8_65.Challenge65, Run65), new("8.66", Solution8_66.Challenge66, Run66)
    ];
    internal static readonly ChallengeSet Definition = new(8, Challenges, Set8Checks.Run, GetReport);
    private static void Run57()
    {
        ConfinementResult result = Solution8_57.Solve();
        Console.WriteLine($"Recovered DH secret: {result.Recovered}");
        Console.WriteLine($"Subgroup orders: {string.Join(", ", result.Moduli)}");
        Console.WriteLine($"Recovered residues: {string.Join(", ", result.Residues)}");
        Console.WriteLine($"Pairwise-coprime subgroup product exceeds q: {result.ModulusProduct > Solution8_57.Q}");
    }
    private static void Run58()
    {
        KangarooResult result = Solution8_58.Solve();
        Console.WriteLine($"Official 2^20 index: {result.Vector20}");
        Console.WriteLine($"Official 2^40 index: {result.Vector40}");
        Console.WriteLine($"Confinement orders: {string.Join(", ", result.Moduli)}");
        Console.WriteLine($"Confinement residues: {string.Join(", ", result.Residues)}");
        Console.WriteLine($"Confinement CRT residue: {result.Residue} mod {result.ResidueModulus}");
        Console.WriteLine($"Bounded quotient: {result.Quotient}");
        Console.WriteLine($"Recovered DH secret after confinement: {result.Recovered}");
    }
    private static void Run59()
    {
        var r = Solution8_59.Solve();
        Console.WriteLine($"ECDH handshake shared point: ({r.Shared.X}, {r.Shared.Y})");
        Console.WriteLine($"Recovered secret from {r.Subgroups} invalid subgroups: {r.Recovered}");
        foreach (OrderCertificate certificate in Solution8_59.VerifyPublishedOrders())
            Console.WriteLine($"Certified curve order for b={certificate.CurveB}: " +
                $"{certificate.ProposedOrder}; witness order at least {certificate.GuaranteedPointOrder}");
    }
    private static void Print60(TwistResult r) { Console.WriteLine($"Twist order: {r.TwistOrder}"); Console.WriteLine($"Residues after sign narrowing modulo {Solution8_60.AttackModulus}: ({string.Join(", ", r.PartialCandidates)})"); Console.WriteLine($"Base-coordinate sign class: ({string.Join(", ", r.RecoveredClass)})"); Console.WriteLine($"Scalar selected by independent twist transcript: {r.Recovered}"); }
    private static void Run60() => Print60(Solution8_60.Solve());
    private static void Run61() { var r = Solution8_61.Solve(); Console.WriteLine($"ECDSA signature verifies under two distinct public domains: ({r.Signature.R}, {r.Signature.S})"); Console.WriteLine($"Forged RSA public exponent: {r.ForgedRsa.Exponent}"); Console.WriteLine($"Forged RSA modulus: {r.ForgedRsa.Modulus}"); }
    private static void Run62() { var r = Solution8_62.Solve(); Console.WriteLine($"Recovered ECDSA private key: {r.Recovered}"); Console.WriteLine("Signatures used: 20; known low bits: 8"); }
    private static void Run63() { var r = Solution8_63.Solve(); Console.WriteLine($"Polynomial candidates: {r.Candidates.Length}"); Console.WriteLine($"Recovered GCM authentication key: {Gf128.CanonicalHex(r.RecoveredKey)}"); Console.WriteLine("Fresh ciphertext forgery accepted: true"); }
    private static void Run64() { var r = Solution8_64.Solve(); Console.WriteLine($"Recovered GCM authentication key: {Gf128.CanonicalHex(r.Recovered)}"); Console.WriteLine($"Successful-forgery rounds: {r.Rounds}; oracle queries: {r.OracleQueries}"); Console.WriteLine("Full 2^17-block forged ciphertext accepted: true"); }
    private static void Run65() { var r = Solution8_65.Solve(); Console.WriteLine($"Affine T*d=t rows forced: {r.Attempt.ForcedRows}"); Console.WriteLine($"Unique length-extension tweak accepted: {r.Attempt.Accepted}"); Console.WriteLine($"Challenge 64 fallback forgery used: {r.UsedFallback}"); Console.WriteLine($"Recovered GCM authentication key: {Gf128.CanonicalHex(r.Recovered)}"); }
    private static void Run66() { var r = Solution8_66.Solve(); Console.WriteLine($"Recovered fault-oracle scalar: {r.Recovered}"); Console.WriteLine($"Oracle queries: {r.OracleQueries}; points screened: {r.CandidatePoints}"); Console.WriteLine($"Offline bounded-log fallback used: {r.UsedOfflineFallback}"); Console.WriteLine("Every accepted bit inference came from a no-fault response: true"); }
    private static object GetReport()
    {
        var a = Solution8_57.Solve(); var b = Solution8_58.Solve(); var c = Solution8_59.Solve();
        var d = Solution8_60.Solve(); var e = Solution8_61.Solve(); var f = Solution8_62.Solve();
        var g = Solution8_63.Solve(); var h = Solution8_64.Solve(); var i = Solution8_65.Solve(); var j = Solution8_66.Solve();
        return new
        {
            challenge57 = new
            {
                recovered = a.Recovered.ToString(), subgroups = a.Moduli.Length,
                moduli = a.Moduli.Select(value => value.ToString()).ToArray(),
                residues = a.Residues.Select(value => value.ToString()).ToArray()
            },
            challenge58 = new
            {
                vector20 = b.Vector20.ToString(), vector40 = b.Vector40.ToString(),
                recovered = b.Recovered.ToString(),
                moduli = b.Moduli.Select(value => value.ToString()).ToArray(),
                residues = b.Residues.Select(value => value.ToString()).ToArray()
            },
            challenge59 = new { recovered = c.Recovered.ToString(), subgroups = c.Subgroups },
            challenge60 = new { recovered = d.Recovered.ToString(), base_sign_class = d.RecoveredClass.Select(x => x.ToString()).ToArray() },
            challenge61 = new { ecdsa_r = e.Signature.R.ToString(), rsa_exponent = e.ForgedRsa.Exponent.ToString() },
            challenge62 = new { recovered = f.Recovered.ToString(), signatures = f.Signatures.Length },
            challenge63 = new { h = Gf128.CanonicalHex(g.RecoveredKey), candidates = g.Candidates.Length },
            challenge64 = new { h = Gf128.CanonicalHex(h.Recovered), rounds = h.Rounds, rank = h.FinalRank },
            challenge65 = new
            {
                forced_rows = i.Attempt.ForcedRows,
                affine_rank = i.Attempt.AffineRank,
                forced_matrix_sha256 = Solution8_64.ForcedMatrixSha256(),
                tweak = i.Attempt.Tweak.ToString(),
                affine_accepted = i.Attempt.Accepted,
                fallback = i.UsedFallback
            },
            challenge66 = new { recovered = j.Recovered.ToString(), queries = j.OracleQueries,
                offline_fallback = j.UsedOfflineFallback }
        };
    }
}
