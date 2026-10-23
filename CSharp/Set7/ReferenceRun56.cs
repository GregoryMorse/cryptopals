using System.Security.Cryptography;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace Cryptopals.Set7;

internal static class ReferenceRun56
{
    private const int Runs = 16;
    private const long CheckpointInterval = 1_000_000;

    private sealed record Checkpoint(
        int Version,
        long SamplesPerAlignment,
        int CookieLength,
        string ReferenceSha256,
        long[] Completed,
        long[][] Z16,
        long[][] Z32);

    internal static int Run(string[] args)
    {
        if (args.Length < 1 || !long.TryParse(args[0], out long samples) ||
            samples < 1 || samples > (long.MaxValue - 1) / Runs)
        {
            Console.Error.WriteLine(
                "Usage: --run-rc4-56 <samples-per-alignment> [max-new-queries] " +
                "[--calibration-result path] [--workers 1..32]");
            return 2;
        }
        long remainingThisInvocation = long.MaxValue;
        string? calibrationPath = null;
        int workers = Math.Min(4, Environment.ProcessorCount);
        bool hasLimit = false;
        bool hasWorkers = false;
        for (int index = 1; index < args.Length; index++)
        {
            if (args[index] == "--calibration-result" &&
                calibrationPath is null && index + 1 < args.Length)
                calibrationPath = args[++index];
            else if (args[index] == "--workers" && !hasWorkers &&
                index + 1 < args.Length &&
                int.TryParse(args[index + 1], out int requestedWorkers) &&
                requestedWorkers is >= 1 and <= 32)
            {
                workers = requestedWorkers;
                hasWorkers = true;
                index++;
            }
            else if (!hasLimit && long.TryParse(args[index], out long limit) && limit > 0)
            {
                remainingThisInvocation = limit;
                hasLimit = true;
            }
            else
            {
                Console.Error.WriteLine("Invalid RC4 run arguments.");
                return 2;
            }
        }
        if (calibrationPath is null &&
            samples >= Solution7_56.ReferenceConditionalSampleBudget)
        {
            string cached = ChallengeData.PathTo(Path.Combine(
                "rc4_empirical_2p39",
                $"total-calibration-{Rc4ScoreMoments.EmpiricalInteriorMinimumSamples}-result.json"));
            if (File.Exists(cached)) calibrationPath = cached;
        }
        Rc4Qualification56.Receipt? receipt = null;
        if (calibrationPath is not null)
        {
            try
            {
                receipt = Rc4Qualification56.Load(calibrationPath);
            }
            catch (Exception error) when (error is InvalidDataException or
                IOException or JsonException or KeyNotFoundException or
                InvalidOperationException or ArgumentException)
            {
                Console.Error.WriteLine($"RC4 calibration rejected: {error.Message}");
                return 2;
            }
        }
        if (receipt is not null && samples < Solution7_56.ReferenceConditionalSampleBudget)
        {
            Console.Error.WriteLine(
                "Qualified RC4 attack needs the full per-alignment budget.");
            return 2;
        }
        string stem = receipt is null ? $"reference-{samples}" :
            $"reference-qualified-{samples}-{receipt.ResultSha256}";
        string outputDir = Path.Combine(Directory.GetCurrentDirectory(), "outputs", "7.56");
        Directory.CreateDirectory(outputDir);
        string checkpointPath = Path.Combine(outputDir, $"{stem}.json");
        var reference = Solution7_56.ReferenceCounts(); // Verifies the pinned SHA-256.
        bool referenceObservedGuardPresent =
            Solution7_56.ReferenceObservedGuard(reference.Z16) &&
            Solution7_56.ReferenceObservedGuard(reference.Z32);
        int length = Solution7_56.Cookie.Length;
        int secondRuns = Math.Max(0, length - 16);
        Checkpoint state = LoadCheckpoint(checkpointPath, samples, length) ??
            new(1, samples, length, Solution7_56.ReferenceTableSha256,
                new long[Runs], Enumerable.Range(0, Runs)
                    .Select(_ => new long[256]).ToArray(),
                Enumerable.Range(0, secondRuns)
                    .Select(_ => new long[256]).ToArray());
        Validate(state, samples, length);
        long startingCompleted = state.Completed.Sum();
        long generated = 0;

        for (int run = 0; run < Runs && remainingThisInvocation > 0; run++)
        {
            byte[] prefix = Enumerable.Repeat((byte)'A', Solution7_56.Z16Index - run).ToArray();
            while (state.Completed[run] < samples && remainingThisInvocation > 0)
            {
                long batch = Math.Min(CheckpointInterval,
                    Math.Min(samples - state.Completed[run], remainingThisInvocation));
                generated += CollectParallelBatch(prefix, state.Z16[run],
                    run < secondRuns ? state.Z32[run] : null, batch, workers);
                state.Completed[run] += batch;
                remainingThisInvocation -= batch;
                WriteAtomically(checkpointPath, JsonSerializer.SerializeToUtf8Bytes(state));
                Console.Error.WriteLine($"RC4 reference run {run + 1}/{Runs}: " +
                    $"{state.Completed[run]:N0}/{samples:N0} samples saved");
            }
        }

        long completed = state.Completed.Sum();
        if (generated != completed - startingCompleted)
            throw new InvalidOperationException("RC4 oracle query count disagrees with the checkpoint.");
        if (completed != Runs * samples)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                status = "checkpointed",
                completedQueries = completed,
                plannedQueries = Runs * samples,
                checkpointPath,
                calibrationResultSha256 = receipt?.ResultSha256
            }));
            return 0;
        }

        byte[] candidate = new byte[length];
        BigInteger[] integerMargins = new BigInteger[length];
        for (int position = 0; position < length; position++)
        {
            long[] histogram = position < 16 ? state.Z16[position] : state.Z32[position - 16];
            long[] weights = position < 16 ? reference.Z16 : reference.Z32;
            (candidate[position], integerMargins[position]) =
                Solution7_56.ReferenceIntegerLikelihoodMarginManual(histogram, weights);
        }
        BigInteger marginThreshold = 2 * (BigInteger)samples * 8193;
        bool hostMarginCertificatePresent =
            integerMargins.All(margin => margin > marginThreshold);
        string resultPath = Path.Combine(outputDir, $"{stem}-result.json");
        var result = new
        {
            status = !referenceObservedGuardPresent
                ? "reference-guard-failed"
                : hostMarginCertificatePresent
                    ? "candidate-with-margin-certificate" : "no-margin-certificate",
            sampleCountPerAlignment = samples,
            sampleQueries = completed,
            candidateHex = Convert.ToHexStringLower(candidate),
            candidateAscii = Encoding.ASCII.GetString(candidate),
            margins = integerMargins.Select(margin => margin.ToString()).ToArray(),
            hostMarginThreshold = marginThreshold.ToString(),
            hostMarginCertificatePresent,
            matchesKnownCookie = candidate.SequenceEqual(Solution7_56.Cookie),
            referenceSha256 = Solution7_56.ReferenceTableSha256,
            checkpointSha256 = Convert.ToHexStringLower(
                SHA256.HashData(File.ReadAllBytes(checkpointPath))),
            conditionalBoundApplies = samples >=
                Solution7_56.ReferenceConditionalSampleBudget,
            fixedTableAccuracyProved = false,
            unconditionalFailureBoundCertified = false,
            referenceObservedGuardPresent,
            qualifiedCalibration = receipt is not null,
            calibrationResultSha256 = receipt?.ResultSha256,
            calibrationCheckpointSha256 = receipt?.CheckpointSha256,
            populationHypothesis = receipt is null ? null :
                "RC4ScoreMomentTotal.Interior",
            populationHypothesisProved = false,
            conditionalTotalFailureBound = receipt is not null &&
                samples >= Solution7_56.ReferenceConditionalSampleBudget ? "2^-128" : null,
            releasedCandidateHex = receipt is not null &&
                referenceObservedGuardPresent && hostMarginCertificatePresent
                    ? Convert.ToHexStringLower(candidate) : null
        };
        WriteAtomically(resultPath, JsonSerializer.SerializeToUtf8Bytes(result));
        Console.WriteLine(JsonSerializer.Serialize(result));
        return 0;
    }

    private sealed record WorkerCounts(long[] Z16, long[]? Z32, long Queries);

    private static long CollectParallelBatch(byte[] prefix, long[] z16,
        long[]? z32, long count, int workers)
    {
        int activeWorkers = (int)Math.Min(count, workers);
        var local = new WorkerCounts[activeWorkers];
        Parallel.For(0, activeWorkers,
            new ParallelOptions { MaxDegreeOfParallelism = activeWorkers }, index =>
            {
                long allocation = count / activeWorkers +
                    (index < count % activeWorkers ? 1 : 0);
                var oracle = new Rc4CookieOracle();
                var first = new long[256];
                long[]? second = z32 is null ? null : new long[256];
                CollectBatch(oracle, prefix, first, second, allocation);
                local[index] = new(first, second, oracle.Queries);
            });
        long generated = 0;
        foreach (WorkerCounts worker in local)
        {
            if (worker.Queries != worker.Z16.Sum() ||
                (worker.Z32 is not null && worker.Queries != worker.Z32.Sum()))
                throw new InvalidOperationException("RC4 worker histogram disagrees with its queries.");
            generated += worker.Queries;
            for (int value = 0; value < 256; value++)
            {
                z16[value] += worker.Z16[value];
                if (z32 is not null && worker.Z32 is not null)
                    z32[value] += worker.Z32[value];
            }
        }
        if (generated != count)
            throw new InvalidOperationException("RC4 worker query allocation mismatch.");
        return generated;
    }

    // Keep the hot encryption loop in its own stack frame. Some runtimes
    // reserve temporary stack space in inlined cryptographic operations;
    // returning once per checkpoint prevents accumulation across billions
    // of oracle calls.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void CollectBatch(Rc4CookieOracle oracle, byte[] prefix,
        long[] z16, long[]? z32, long count)
    {
        for (long index = 0; index < count; index++)
        {
            byte[] ciphertext = oracle.Encrypt(prefix);
            z16[ciphertext[Solution7_56.Z16Index]]++;
            if (z32 is not null)
                z32[ciphertext[Solution7_56.Z32Index]]++;
        }
    }

    private static void Validate(Checkpoint state, long samples, int length)
    {
        int secondRuns = Math.Max(0, length - 16);
        if (state.Version != 1 || state.SamplesPerAlignment != samples ||
            state.CookieLength != length ||
            state.ReferenceSha256 != Solution7_56.ReferenceTableSha256 ||
            state.Completed is null || state.Completed.Length != Runs ||
            state.Z16 is null || state.Z16.Length != Runs ||
            state.Z32 is null || state.Z32.Length != secondRuns)
            throw new InvalidDataException("RC4 checkpoint metadata mismatch.");
        for (int run = 0; run < Runs; run++)
        {
            long count = state.Completed[run];
            if (count < 0 || count > samples || state.Z16[run] is null ||
                state.Z16[run].Length != 256 ||
                state.Z16[run].Any(value => value < 0) ||
                state.Z16[run].Sum() != count)
                throw new InvalidDataException("Invalid RC4 z16 histogram checkpoint.");
            if (run < secondRuns && (state.Z32[run] is null ||
                state.Z32[run].Length != 256 ||
                state.Z32[run].Any(value => value < 0) ||
                state.Z32[run].Sum() != count))
                throw new InvalidDataException("Invalid RC4 z32 histogram checkpoint.");
        }
    }

    internal static void WriteAtomically(string path, byte[] content)
    {
        string temporary = path + ".tmp";
        File.WriteAllBytes(temporary, content);
        ReplaceWithRetry(temporary, path);
    }

    private static Checkpoint? LoadCheckpoint(string path, long samples, int length)
    {
        Checkpoint? ReadValid(string candidate)
        {
            if (!File.Exists(candidate)) return null;
            try
            {
                Checkpoint? value = JsonSerializer.Deserialize<Checkpoint>(
                    File.ReadAllBytes(candidate));
                if (value is null) return null;
                Validate(value, samples, length);
                return value;
            }
            catch (JsonException) { return null; }
            catch (InvalidDataException) { return null; }
            catch (OverflowException) { return null; }
        }

        Checkpoint? main = ReadValid(path);
        Checkpoint? temporary = ReadValid(path + ".tmp");
        if (temporary is not null && (main is null ||
            (Extends(temporary, main) &&
             temporary.Completed.Sum() > main.Completed.Sum())))
        {
            ReplaceWithRetry(path + ".tmp", path);
            return temporary;
        }
        if (main is null && File.Exists(path))
            throw new InvalidDataException("Invalid RC4 checkpoint.");
        return main;
    }

    private static bool Extends(Checkpoint next, Checkpoint prior)
    {
        for (int run = 0; run < Runs; run++)
        {
            if (next.Completed[run] < prior.Completed[run]) return false;
            for (int value = 0; value < 256; value++)
                if (next.Z16[run][value] < prior.Z16[run][value])
                    return false;
        }
        for (int run = 0; run < prior.Z32.Length; run++)
            for (int value = 0; value < 256; value++)
                if (next.Z32[run][value] < prior.Z32[run][value])
                    return false;
        return true;
    }

    internal static void ReplaceWithRetry(string temporary, string path)
    {
        // Windows readers and antivirus scanners can briefly hold the old
        // checkpoint open. Keep the newer temporary file and retry the
        // atomic replacement instead of losing a multi-hour run.
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                File.Move(temporary, path, true);
                return;
            }
            catch (IOException) when (attempt < 99) { }
            catch (UnauthorizedAccessException) when (attempt < 99) { }
            Thread.Sleep(100);
        }
    }
}
