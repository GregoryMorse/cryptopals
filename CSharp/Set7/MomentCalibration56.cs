using System.Security.Cryptography;
using System.Runtime.CompilerServices;
using System.Text.Json;

namespace Cryptopals.Set7;

/// <summary>
/// Resumable fresh-key z16/z32 calibration for the total-failure theorem.
/// Passing sampled guards does not establish the exact population premise.
/// </summary>
internal static class MomentCalibration56
{
    private const long CheckpointInterval = 1_000_000;
    private const string EmpiricalInteriorProtocol = "2026-10-17-fixed-2p39-v1";

    private sealed record Checkpoint(
        int Version,
        long Samples,
        string ReferenceSha256,
        long Completed,
        long[] Z16,
        long[] Z32,
        string? EmpiricalInteriorProtocol = null);

    internal static int Run(string[] args)
    {
        if (args.Length < 1 || !long.TryParse(args[0], out long samples) ||
            samples < 1)
        {
            Console.Error.WriteLine(
                "Usage: --calibrate-rc4-56 <samples> [max-new-queries] [--workers 1..128]");
            return 2;
        }

        // Check the committed table before collecting fresh samples.
        _ = Solution7_56.ReferenceCounts();
        long remaining = long.MaxValue;
        int workers = Math.Min(4, Environment.ProcessorCount);
        bool hasLimit = false, hasWorkers = false;
        for (int index = 1; index < args.Length; index++)
        {
            if (args[index] == "--workers" && !hasWorkers && index + 1 < args.Length &&
                int.TryParse(args[index + 1], out int requestedWorkers) &&
                requestedWorkers is >= 1 and <= 128)
            {
                workers = requestedWorkers;
                hasWorkers = true;
                index++;
            }
            else if (!hasLimit && long.TryParse(args[index], out long limit) && limit > 0)
            {
                remaining = limit;
                hasLimit = true;
            }
            else
            {
                Console.Error.WriteLine("Invalid RC4 calibration arguments.");
                return 2;
            }
        }
        string outputDir = Path.Combine(Directory.GetCurrentDirectory(), "outputs", "7.56");
        Directory.CreateDirectory(outputDir);
        string path = Path.Combine(outputDir, $"total-calibration-{samples}.json");
        Checkpoint state = LoadCheckpoint(path, samples) ??
            new(1, samples, Solution7_56.ReferenceTableSha256, 0,
                new long[256], new long[256],
                samples >= Rc4ScoreMoments.EmpiricalInteriorMinimumSamples
                    ? EmpiricalInteriorProtocol : null);
        Validate(state, samples);
        if (samples >= Rc4ScoreMoments.EmpiricalInteriorMinimumSamples &&
            state.EmpiricalInteriorProtocol != EmpiricalInteriorProtocol)
            throw new InvalidDataException(
                "The RC4 empirical checkpoint lacks its predeclared protocol marker.");
        long startingCompleted = state.Completed;
        CheckKeystreamSpecialization();
        long generated = 0;
        Console.Error.WriteLine($"RC4 total calibration: {workers} collection workers");

        while (state.Completed < samples && remaining > 0)
        {
            long batch = Math.Min(CheckpointInterval,
                Math.Min(samples - state.Completed, remaining));
            generated += CollectParallelBatch(state.Z16, state.Z32,
                batch, workers);
            state = state with { Completed = state.Completed + batch };
            remaining -= batch;
            ReferenceRun56.WriteAtomically(path, JsonSerializer.SerializeToUtf8Bytes(state));
            Console.Error.WriteLine($"RC4 total calibration: " +
                $"{state.Completed:N0}/{samples:N0} samples saved");
        }

        if (generated != state.Completed - startingCompleted)
            throw new InvalidOperationException(
                "RC4 calibration query count disagrees with checkpoint.");
        if (state.Completed != samples)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                status = "checkpointed",
                completedQueries = state.Completed,
                plannedQueries = samples,
                checkpointPath = path
            }));
            return 0;
        }

        Rc4ScoreMoments.RowCheck z16 = Rc4ScoreMoments.CheckTotalRow(state.Z16, 0);
        Rc4ScoreMoments.RowCheck z32 = Rc4ScoreMoments.CheckTotalRow(state.Z32, 1);
        Rc4ScoreMoments.EmpiricalInteriorRowCheck empiricalZ16 =
            Rc4ScoreMoments.CheckEmpiricalInteriorRow(state.Z16, 0);
        Rc4ScoreMoments.EmpiricalInteriorRowCheck empiricalZ32 =
            Rc4ScoreMoments.CheckEmpiricalInteriorRow(state.Z32, 1);
        bool guard = z16.ObservedGuardPassed && z32.ObservedGuardPassed;
        bool budget = z16.SampleBudgetMet && z32.SampleBudgetMet;
        bool empiricalGuard = empiricalZ16.ObservedGuardPassed && empiricalZ32.ObservedGuardPassed;
        bool empiricalBudget = empiricalZ16.SampleBudgetMet && empiricalZ32.SampleBudgetMet;
        bool empiricalProtocol = state.EmpiricalInteriorProtocol == EmpiricalInteriorProtocol;
        var result = new
        {
            status = guard && budget ? "observed-guard-passed" : "not-qualified",
            sampleQueries = samples,
            totalProfileBudgetMet = budget,
            observedGuardPassed = guard,
            empiricalInteriorObservedGuardPassed = empiricalGuard,
            empiricalInteriorSampleBudgetMet = empiricalBudget,
            empiricalInteriorProtocolPredeclared = empiricalProtocol,
            freshIndependentEmpiricalInteriorFalseCertificationBound =
                empiricalGuard && empiricalBudget && empiricalProtocol ? "2^-130" : null,
            failedShifts = new[]
            {
                z16.Checks.Where(check => !check.Passed).Select(check => check.Shift).ToArray(),
                z32.Checks.Where(check => !check.Passed).Select(check => check.Shift).ToArray()
            },
            referenceSha256 = Solution7_56.ReferenceTableSha256,
            checkpointSha256 = Convert.ToHexStringLower(
                SHA256.HashData(File.ReadAllBytes(path))),
            populationHypothesis = "RC4ScoreMomentTotal.Interior",
            populationHypothesisProved = false,
            samplingAssumptions = empiricalProtocol
                ? new[]
                {
                    "independent-uniform-128-bit-keys-per-query",
                    "independent-calibration-and-attack-samples",
                    "empirical-interior-samples-independent-of-fixed-reference-table"
                }
                : new[]
                {
                    "independent-uniform-128-bit-keys-per-query",
                    "independent-calibration-and-attack-samples"
                },
            conditionalTotalFailureBound = budget ? "2^-128" : null,
            conditionalFailureIncludes = budget
                ? new[] { "calibration-rejection", "wrong-cookie", "missing-margin" }
                : Array.Empty<string>(),
            acceptedBadMeanBound = budget ? "2^-130" : null,
            actualPopulationInteriorProved = false,
            unconditionalFailureBoundCertified = false
        };
        ReferenceRun56.WriteAtomically(
            Path.Combine(outputDir, $"total-calibration-{samples}-result.json"),
            JsonSerializer.SerializeToUtf8Bytes(result));
        Console.WriteLine(JsonSerializer.Serialize(result));
        return 0;
    }

    private sealed record WorkerCounts(long[] Z16, long[] Z32, long Queries);

    private static long CollectParallelBatch(long[] z16, long[] z32,
        long count, int workers)
    {
        int activeWorkers = (int)Math.Min(count, workers);
        var local = new WorkerCounts[activeWorkers];
        Parallel.For(0, activeWorkers,
            new ParallelOptions { MaxDegreeOfParallelism = activeWorkers }, index =>
            {
                long allocation = count / activeWorkers +
                    (index < count % activeWorkers ? 1 : 0);
                var first = new long[256];
                var second = new long[256];
                CollectBatch(first, second, allocation);
                local[index] = new(first, second, allocation);
            });
        long generated = 0;
        foreach (WorkerCounts worker in local)
        {
            if (worker.Queries != worker.Z16.Sum() ||
                worker.Queries != worker.Z32.Sum())
                throw new InvalidOperationException("RC4 worker histogram disagrees with its queries.");
            generated += worker.Queries;
            for (int value = 0; value < 256; value++)
            {
                z16[value] += worker.Z16[value];
                z32[value] += worker.Z32[value];
            }
        }
        if (generated != count)
            throw new InvalidOperationException("RC4 worker query allocation mismatch.");
        return generated;
    }

    // A 32-byte zero prefix makes the observed ciphertext bytes equal the
    // keystream at positions 16 and 32. Draw 16 independent key bytes per
    // query in bulk; no cookie bytes or ciphertext allocations are needed.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void CollectBatch(long[] z16, long[] z32, long count)
    {
        byte[] keys = new byte[16 * 1024];
        for (long index = 0; index < count;)
        {
            int block = (int)Math.Min(1024, count - index);
            RandomNumberGenerator.Fill(keys.AsSpan(0, 16 * block));
            for (int keyIndex = 0; keyIndex < block; keyIndex++)
            {
                (byte first, byte second) = First32Keystream(
                    keys.AsSpan(16 * keyIndex, 16));
                z16[first]++;
                z32[second]++;
            }
            index += block;
        }
    }

    private static (byte Z16, byte Z32) First32Keystream(ReadOnlySpan<byte> key)
    {
        Span<byte> state = stackalloc byte[256];
        for (int index = 0; index < 256; index++) state[index] = (byte)index;
        int j = 0;
        for (int index = 0; index < 256; index++)
        {
            j = (j + state[index] + key[index & 15]) & 255;
            (state[index], state[j]) = (state[j], state[index]);
        }
        int i = 0;
        j = 0;
        byte z16 = 0, z32 = 0;
        for (int offset = 0; offset <= Solution7_56.Z32Index; offset++)
        {
            i = (i + 1) & 255;
            j = (j + state[i]) & 255;
            (state[i], state[j]) = (state[j], state[i]);
            byte output = state[(state[i] + state[j]) & 255];
            if (offset == Solution7_56.Z16Index) z16 = output;
            if (offset == Solution7_56.Z32Index) z32 = output;
        }
        return (z16, z32);
    }

    private static void CheckKeystreamSpecialization()
    {
        byte[] zero = new byte[Solution7_56.Z32Index + 1];
        for (int pattern = 0; pattern < 260; pattern++)
        {
            byte[] key = pattern < 4
                ? Enumerable.Range(0, 16).Select(index => pattern switch
                {
                    0 => (byte)0,
                    1 => (byte)255,
                    2 => (byte)index,
                    _ => (byte)(255 - 11 * index)
                }).ToArray()
                : SHA256.HashData(BitConverter.GetBytes(pattern))[..16];
            byte[] reference = Solution7_56.Rc4(zero, key);
            (byte z16, byte z32) = First32Keystream(key);
            if (z16 != reference[Solution7_56.Z16Index] ||
                z32 != reference[Solution7_56.Z32Index])
                throw new InvalidOperationException(
                    "RC4 keystream specialization disagrees with the reference implementation.");
        }
    }

    private static void Validate(Checkpoint state, long samples)
    {
        if (state.Version != 1 || state.Samples != samples ||
            state.ReferenceSha256 != Solution7_56.ReferenceTableSha256 ||
            state.Completed < 0 || state.Completed > samples ||
            state.EmpiricalInteriorProtocol is not null and not EmpiricalInteriorProtocol ||
            state.Z16 is null || state.Z16.Length != 256 ||
            state.Z32 is null || state.Z32.Length != 256 ||
            state.Z16.Any(value => value < 0) ||
            state.Z32.Any(value => value < 0) ||
            state.Z16.Sum() != state.Completed ||
            state.Z32.Sum() != state.Completed)
            throw new InvalidDataException("Invalid RC4 calibration checkpoint.");
    }

    private static Checkpoint? LoadCheckpoint(string path, long samples)
    {
        Checkpoint? ReadValid(string candidate)
        {
            if (!File.Exists(candidate)) return null;
            try
            {
                Checkpoint? state = JsonSerializer.Deserialize<Checkpoint>(
                    File.ReadAllBytes(candidate));
                if (state is null) return null;
                Validate(state, samples);
                return state;
            }
            catch (JsonException) { return null; }
            catch (InvalidDataException) { return null; }
            catch (OverflowException) { return null; }
        }

        Checkpoint? main = ReadValid(path);
        Checkpoint? newer = ReadValid(path + ".tmp");
        if (newer is not null && (main is null ||
            (newer.Completed > main.Completed &&
             newer.EmpiricalInteriorProtocol == main.EmpiricalInteriorProtocol &&
             Enumerable.Range(0, 256).All(value =>
                 newer.Z16[value] >= main.Z16[value] &&
                 newer.Z32[value] >= main.Z32[value]))))
        {
            ReferenceRun56.ReplaceWithRetry(path + ".tmp", path);
            return newer;
        }
        if (main is null && File.Exists(path))
            throw new InvalidDataException("Invalid RC4 calibration checkpoint.");
        return main;
    }
}
