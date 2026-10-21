using System.Security.Cryptography;
using System.Text.Json;

namespace Cryptopals.Set7;

/// <summary>
/// Rechecks a completed fresh calibration before binding it to a new attack.
/// This verifies the observed guard and file identity, not the population or
/// operating-system entropy assumptions of the conditional probability proof.
/// </summary>
internal static class Rc4Qualification56
{
    internal sealed record Receipt(long Samples, string ResultSha256,
        string CheckpointSha256);

    private sealed record Checkpoint(int Version, long Samples,
        string ReferenceSha256, long Completed, long[] Z16, long[] Z32,
        string? EmpiricalInteriorProtocol = null);

    internal static Receipt Load(string resultPath)
    {
        byte[] resultBytes = File.ReadAllBytes(resultPath);
        using JsonDocument document = JsonDocument.Parse(resultBytes);
        JsonElement result = document.RootElement;
        if (result.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Invalid RC4 calibration result.");
        long samples = result.GetProperty("sampleQueries").GetInt64();
        if (samples < Rc4ScoreMoments.TotalMinimumCalibrationSamples)
            throw new InvalidDataException("RC4 total calibration sample budget is incomplete.");
        if (Path.GetFileName(resultPath) !=
            $"total-calibration-{samples}-result.json")
            throw new InvalidDataException("RC4 calibration result filename disagrees with sample budget.");
        bool empiricalProtocol = result.GetProperty("empiricalInteriorProtocolPredeclared").GetBoolean();
        if (empiricalProtocol && samples < Rc4ScoreMoments.EmpiricalInteriorMinimumSamples)
            throw new InvalidDataException("RC4 empirical protocol sample budget is incomplete.");
        string[] expectedAssumptions = empiricalProtocol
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
            };
        if (result.GetProperty("status").GetString() != "observed-guard-passed" ||
            !result.GetProperty("totalProfileBudgetMet").GetBoolean() ||
            !result.GetProperty("observedGuardPassed").GetBoolean() ||
            result.GetProperty("referenceSha256").GetString() !=
                Solution7_56.ReferenceTableSha256 ||
            result.GetProperty("populationHypothesis").GetString() !=
                "RC4ScoreMomentTotal.Interior" ||
            result.GetProperty("populationHypothesisProved").GetBoolean() ||
            !StringArrayEquals(result.GetProperty("samplingAssumptions"),
                expectedAssumptions) ||
            result.GetProperty("conditionalTotalFailureBound").GetString() != "2^-128" ||
            !StringArrayEquals(result.GetProperty("conditionalFailureIncludes"),
                "calibration-rejection", "wrong-cookie", "missing-margin") ||
            result.GetProperty("acceptedBadMeanBound").GetString() != "2^-130" ||
            result.GetProperty("unconditionalFailureBoundCertified").GetBoolean())
            throw new InvalidDataException("RC4 calibration receipt is not qualified.");
        JsonElement failed = result.GetProperty("failedShifts");
        if (failed.ValueKind != JsonValueKind.Array || failed.GetArrayLength() != 2 ||
            failed[0].ValueKind != JsonValueKind.Array || failed[0].GetArrayLength() != 0 ||
            failed[1].ValueKind != JsonValueKind.Array || failed[1].GetArrayLength() != 0)
            throw new InvalidDataException("RC4 calibration receipt has failed shifts.");

        string checkpointPath = Path.Combine(
            Path.GetDirectoryName(Path.GetFullPath(resultPath))!,
            $"total-calibration-{samples}.json");
        byte[] checkpointBytes = File.ReadAllBytes(checkpointPath);
        string checkpointSha256 = Convert.ToHexStringLower(
            SHA256.HashData(checkpointBytes));
        if (result.GetProperty("checkpointSha256").GetString() != checkpointSha256)
            throw new InvalidDataException("RC4 calibration checkpoint hash mismatch.");
        Checkpoint? checkpoint = JsonSerializer.Deserialize<Checkpoint>(checkpointBytes);
        if (checkpoint is null || checkpoint.Version != 1 ||
            checkpoint.Samples != samples || checkpoint.Completed != samples ||
            checkpoint.ReferenceSha256 != Solution7_56.ReferenceTableSha256 ||
            empiricalProtocol != (checkpoint.EmpiricalInteriorProtocol ==
                "2026-10-17-fixed-2p39-v1") ||
            !ValidRow(checkpoint.Z16, samples) || !ValidRow(checkpoint.Z32, samples))
            throw new InvalidDataException("RC4 calibration checkpoint metadata mismatch.");
        if (!Rc4ScoreMoments.CheckTotalRow(checkpoint.Z16, 0).ObservedGuardPassed ||
            !Rc4ScoreMoments.CheckTotalRow(checkpoint.Z32, 1).ObservedGuardPassed)
            throw new InvalidDataException("RC4 calibration checkpoint fails the total guard.");
        return new Receipt(samples, Convert.ToHexStringLower(SHA256.HashData(resultBytes)),
            checkpointSha256);
    }

    private static bool ValidRow(long[]? row, long samples) =>
        row is { Length: 256 } && row.All(value => value >= 0) &&
        row.Aggregate(System.Numerics.BigInteger.Zero,
            (sum, value) => sum + value) == samples;

    private static bool StringArrayEquals(JsonElement value, params string[] expected) =>
        value.ValueKind == JsonValueKind.Array &&
        value.GetArrayLength() == expected.Length &&
        value.EnumerateArray().Select(item => item.GetString())
            .SequenceEqual(expected);
}
