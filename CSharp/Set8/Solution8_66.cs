using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using Cryptopals.Set5;

namespace Cryptopals.Set8;

internal sealed class FaultOracle
{
    private readonly BigInteger _secret;
    private readonly bool _manual;
    private readonly Func<EcPoint?, EcPoint?, bool>? _fault;
    public bool FixedFraming { get; }
    public int Queries { get; private set; }
    public int Bits { get; }

    public FaultOracle(BigInteger secret, int bits, bool manual = false,
        bool fixedFraming = false, Func<EcPoint?, EcPoint?, bool>? fault = null)
    {
        if (bits < 2 || secret.GetBitLength() != bits ||
            secret >> (bits - 1) != BigInteger.One || secret >= Curves.BaseOrder)
            throw new ArgumentException("Secret must be a canonical fixed length base scalar.");
        _secret = secret;
        Bits = bits;
        _manual = manual;
        FixedFraming = fixedFraming;
        _fault = fault;
    }
    internal bool Fault(EcPoint? left, EcPoint? right) => _fault is null
        ? Solution8_66.FaultSelected(left, right, _manual, FixedFraming)
        : _fault(left, right);
    public bool Multiply(EcPoint point)
    {
        if (!Curves.Weierstrass.Contains(point)) throw new ArgumentException("Point is off curve.");
        Queries++;
        EcPoint? accumulator = point;
        for (int index = Bits - 2; index >= 0; index--)
        {
            if (Fault(accumulator, accumulator)) return false;
            accumulator = Curves.Weierstrass.Add(accumulator, accumulator);
            if (((_secret >> index) & 1) == 0) continue;
            if (Fault(accumulator, point)) return false;
            accumulator = Curves.Weierstrass.Add(accumulator, point);
        }
        return true;
    }
}

internal sealed record FaultAttackResult(BigInteger Recovered, int OracleQueries,
    int CandidatePoints, EcPoint Public, bool UsedOfflineFallback = false);

internal static class Solution8_66
{
    private const int SecretBits = 32, FaultDenominator = 64;
    internal const int FullWidthBits = 125, TrialsPerStage = 430_080,
        RawDrawsPerTrial = 256;
    private static readonly BigInteger FixedCoordinateLimit = BigInteger.One << 128;
    internal const int MaxCandidateX = 1 << 23;
    internal static readonly BigInteger Secret = 0xD3A5B79D;
    public static (BigInteger Left, BigInteger Right)[] Trace(BigInteger scalar, int bits)
    {
        if (scalar.GetBitLength() != bits || scalar >> (bits - 1) != 1) throw new ArgumentException();
        BigInteger coefficient = 1;
        List<(BigInteger, BigInteger)> trace = [];
        for (int index = bits - 2; index >= 0; index--)
        {
            trace.Add((coefficient, coefficient)); coefficient *= 2;
            if (((scalar >> index) & 1) != 0) { trace.Add((coefficient, 1)); coefficient++; }
        }
        return [.. trace];
    }
    internal static bool Fault(EcPoint? left, EcPoint? right, bool manual = false)
    {
        byte[] encoded = [.. Protocol.Encode(left), 0, .. Protocol.Encode(right)];
        byte[] hash = manual ? Sha256Manual.Digest(encoded) : SHA256.HashData(encoded);
        ulong sample = BinaryPrimitives.ReadUInt64BigEndian(hash);
        return sample % FaultDenominator == 0;
    }
    private static byte[] EncodeFixedPoint(EcPoint? point)
    {
        byte[] encoded = new byte[33];
        if (point is null) return encoded;
        BigInteger x = point.Value.X, y = point.Value.Y;
        if (x < 0 || y < 0 || x >= FixedCoordinateLimit || y >= FixedCoordinateLimit)
            throw new ArgumentOutOfRangeException(nameof(point),
                "Fault point coordinates must fit 128 bits.");
        byte[] xBytes = x.ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] yBytes = y.ToByteArray(isUnsigned: true, isBigEndian: true);
        encoded[0] = 4;
        xBytes.CopyTo(encoded, 17 - xBytes.Length);
        yBytes.CopyTo(encoded, 33 - yBytes.Length);
        return encoded;
    }
    internal static byte[] EncodeFaultPairFixed(EcPoint? left, EcPoint? right) =>
        [.. EncodeFixedPoint(left), .. EncodeFixedPoint(right)];
    internal static bool FaultFixed(EcPoint? left, EcPoint? right, bool manual = false)
    {
        byte[] encoded = EncodeFaultPairFixed(left, right);
        byte[] hash = manual ? Sha256Manual.Digest(encoded) : SHA256.HashData(encoded);
        ulong sample = BinaryPrimitives.ReadUInt64BigEndian(hash);
        return sample % FaultDenominator == 0;
    }
    internal static bool FaultSelected(EcPoint? left, EcPoint? right,
        bool manual, bool fixedFraming,
        Func<EcPoint?, EcPoint?, bool>? fault = null) => fault is not null
            ? fault(left, right)
            : fixedFraming ? FaultFixed(left, right, manual) : Fault(left, right, manual);
    internal static string FixedFramingVector()
    {
        EcPoint point = Curves.BasePoint;
        BigInteger smallSecret = 5;
        EcPoint smallPublic = Curves.Weierstrass.Scale(point, smallSecret)!.Value;
        FaultAttackResult recovered = Recover(
            new FaultOracle(smallSecret, 3, fixedFraming: true),
            smallPublic, maxCandidateX: 5000, offlineFallback: false);
        if (recovered.Recovered != smallSecret || recovered.UsedOfflineFallback)
            throw new InvalidOperationException("Fixed framing scalar recovery failed.");
        return string.Join("\n",
            Convert.ToHexStringLower(EncodeFaultPairFixed(null, point)),
            Convert.ToHexStringLower(EncodeFaultPairFixed(point, point)),
            FaultFixed(null, point).ToString().ToLowerInvariant(),
            FaultFixed(null, point, manual: true).ToString().ToLowerInvariant(),
            FaultFixed(point, point).ToString().ToLowerInvariant(),
            FaultFixed(point, point, manual: true).ToString().ToLowerInvariant(),
            recovered.Recovered.ToString(),
            recovered.OracleQueries.ToString(),
            recovered.CandidatePoints.ToString());
    }
    private static EcPoint? Advance(EcPoint point, IReadOnlyList<int> prefix,
        bool manual, bool fixedFraming,
        Func<EcPoint?, EcPoint?, bool>? fault = null)
    {
        EcPoint? accumulator = point;
        for (int position = 1; position < prefix.Count; position++)
        {
            if (FaultSelected(accumulator, accumulator, manual, fixedFraming, fault)) throw new InvalidOperationException();
            accumulator = Curves.Weierstrass.Add(accumulator, accumulator);
            if (prefix[position] == 0) continue;
            if (FaultSelected(accumulator, point, manual, fixedFraming, fault)) throw new InvalidOperationException();
            accumulator = Curves.Weierstrass.Add(accumulator, point);
        }
        return accumulator;
    }
    private static int? Discriminating(EcPoint point, IReadOnlyList<int> prefix,
        bool manual, bool fixedFraming,
        Func<EcPoint?, EcPoint?, bool>? fault = null)
    {
        EcPoint? accumulator;
        try { accumulator = Advance(point, prefix, manual, fixedFraming, fault); }
        catch (InvalidOperationException) { return null; }
        if (FaultSelected(accumulator, accumulator, manual, fixedFraming, fault)) return null;
        EcPoint? doubled = Curves.Weierstrass.Add(accumulator, accumulator);
        if (FaultSelected(doubled, point, manual, fixedFraming, fault)) return null;
        EcPoint? one = Curves.Weierstrass.Add(doubled, point);
        bool zeroFault = FaultSelected(doubled, doubled, manual, fixedFraming, fault),
            oneFault = FaultSelected(one, one, manual, fixedFraming, fault);
        return zeroFault == oneFault ? null : zeroFault ? 0 : 1;
    }
    public static FaultAttackResult Recover(FaultOracle oracle, EcPoint publicPoint,
        int maxCandidateX = MaxCandidateX, bool manual = false,
        bool offlineFallback = true, int maxOfflineUnknownBits = 32)
    {
        if (maxCandidateX < 2)
            throw new ArgumentOutOfRangeException(nameof(maxCandidateX), "Candidate limit must include x = 2.");
        if (!Curves.Weierstrass.Contains(publicPoint))
            throw new ArgumentException("Public point must be on the curve.");
        if (maxOfflineUnknownBits < 0)
            throw new ArgumentOutOfRangeException(nameof(maxOfflineUnknownBits));
        List<int> prefix = [1]; int candidates = 0;
        for (BigInteger x = 2; prefix.Count < oracle.Bits - 1 && x <= maxCandidateX; x++)
        {
            EcPoint? point = Curves.Weierstrass.PointFromX(x % Curves.Field);
            if (point is null) continue;
            candidates++;
            int? targeted = Discriminating(point.Value, prefix, manual,
                oracle.FixedFraming);
            if (targeted is null || !oracle.Multiply(point.Value)) continue;
            prefix.Add(1 - targeted.Value);
        }
        if (prefix.Count != oracle.Bits - 1)
        {
            if (!offlineFallback)
                throw new InvalidOperationException($"No discriminating point by x = {maxCandidateX}.");
            BigInteger completed = CompleteSuffix(prefix, oracle.Bits, publicPoint,
                maxOfflineUnknownBits, manual);
            return new(completed, oracle.Queries, candidates, publicPoint, true);
        }
        BigInteger prefixValue = prefix.Aggregate(BigInteger.Zero, (value, bit) => (value << 1) | bit);
        BigInteger zero = prefixValue << 1, one = zero | 1;
        BigInteger recovered = Curves.Weierstrass.Scale(Curves.BasePoint, zero) == publicPoint ? zero :
            Curves.Weierstrass.Scale(Curves.BasePoint, one) == publicPoint ? one :
            throw new InvalidOperationException("Public key did not resolve last bit.");
        return new(recovered, oracle.Queries, candidates, publicPoint);
    }

    internal static BigInteger DrawRawScalar()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        return DecodeMaskedRawScalar(bytes);
    }

    private static BigInteger DecodeMaskedRawScalar(Span<byte> bytes)
    {
        if (bytes.Length != 16) throw new ArgumentException("Raw scalar needs 16 bytes.");
        bytes[0] &= 0x1f;
        return new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
    }

    internal static BigInteger SampleNonzeroScalar(Func<BigInteger>? rawDraw = null,
        int maxDraws = RawDrawsPerTrial)
    {
        if (maxDraws < 1) throw new ArgumentOutOfRangeException(nameof(maxDraws));
        rawDraw ??= DrawRawScalar;
        BigInteger rawUpper = BigInteger.One << FullWidthBits;
        for (int attempt = 0; attempt < maxDraws; attempt++)
        {
            BigInteger raw = rawDraw();
            if (raw < 0 || raw >= rawUpper)
                throw new ArgumentOutOfRangeException(nameof(rawDraw),
                    "Raw scalar draw must be a 125-bit unsigned word.");
            if (raw < Curves.BaseOrder - 1) return raw + 1;
        }
        throw new InvalidOperationException("Bounded nonzero-scalar sampler exhausted.");
    }

    public static FaultAttackResult RecoverWithScalarCandidates(FaultOracle oracle,
        EcPoint publicPoint, Func<BigInteger>? rawDraw = null,
        int trialsPerStage = TrialsPerStage, Action<int, int>? stageProgress = null)
    {
        if (!Curves.Weierstrass.Contains(publicPoint))
            throw new ArgumentException("Public point must be on the curve.");
        if (trialsPerStage < 1)
            throw new ArgumentOutOfRangeException(nameof(trialsPerStage));
        List<int> prefix = [1];
        int candidates = 0;
        while (prefix.Count < oracle.Bits - 1)
        {
            bool advanced = false;
            for (int trial = 0; trial < trialsPerStage; trial++)
            {
                BigInteger scalar = SampleNonzeroScalar(rawDraw);
                EcPoint point = Curves.Weierstrass.Scale(Curves.BasePoint, scalar)
                    ?? throw new ArithmeticException("Nonzero base scalar produced infinity.");
                candidates++;
                int? targeted = Discriminating(point, prefix, false, false, oracle.Fault);
                if (targeted is null || !oracle.Multiply(point)) continue;
                prefix.Add(1 - targeted.Value);
                stageProgress?.Invoke(prefix.Count - 1, candidates);
                advanced = true;
                break;
            }
            if (!advanced)
                throw new InvalidOperationException("Bounded scalar-candidate stage exhausted.");
        }
        BigInteger prefixValue = prefix.Aggregate(BigInteger.Zero,
            (value, bit) => (value << 1) | bit);
        BigInteger zero = prefixValue << 1, one = zero | 1;
        BigInteger recovered = Curves.Weierstrass.Scale(Curves.BasePoint, zero) == publicPoint ? zero :
            Curves.Weierstrass.Scale(Curves.BasePoint, one) == publicPoint ? one :
            throw new InvalidOperationException("Public key did not resolve last bit.");
        return new(recovered, oracle.Queries, candidates, publicPoint);
    }

    public static FaultAttackResult SolveFullWidth(BigInteger secret, bool manual = false)
    {
        EcPoint publicPoint = Curves.Weierstrass.Scale(Curves.BasePoint, secret)
            ?? throw new ArithmeticException("Nonzero base scalar produced infinity.");
        return RecoverWithScalarCandidates(
            new FaultOracle(secret, FullWidthBits, manual, fixedFraming: true),
            publicPoint);
    }

    internal static string ScalarCandidateVector()
    {
        EcPoint point = Curves.BasePoint;
        EcPoint three = Curves.Weierstrass.Scale(point, 3)!.Value;
        bool controlledFault(EcPoint? left, EcPoint? right) =>
            left == right && left == three;
        EcPoint publicPoint = Curves.Weierstrass.Scale(point, 5)!.Value;
        int earlyDraws = 0;
        FaultAttackResult recovered = RecoverWithScalarCandidates(
            new FaultOracle(5, 3, fault: controlledFault), publicPoint,
            rawDraw: () => { earlyDraws++; return BigInteger.Zero; },
            trialsPerStage: 3);
        int exhaustedDraws = 0;
        bool stageExhausted = false;
        try
        {
            RecoverWithScalarCandidates(
                new FaultOracle(5, 3, fault: (_, _) => false), publicPoint,
                rawDraw: () => { exhaustedDraws++; return BigInteger.Zero; },
                trialsPerStage: 2);
        }
        catch (InvalidOperationException error) when
            (error.Message == "Bounded scalar-candidate stage exhausted.")
        {
            stageExhausted = true;
        }
        bool exhausted = false;
        try { SampleNonzeroScalar(() => (BigInteger.One << FullWidthBits) - 1); }
        catch (InvalidOperationException) { exhausted = true; }
        BigInteger[] skippedWords = [BigInteger.One, BigInteger.Zero];
        int skippedIndex = 0;
        FaultAttackResult skipped = RecoverWithScalarCandidates(
            new FaultOracle(5, 3, fault: controlledFault), publicPoint,
            rawDraw: () => skippedWords[skippedIndex++], trialsPerStage: 2);
        EcPoint six = Curves.Weierstrass.Scale(point, 6)!.Value;
        bool faultAtSix(EcPoint? left, EcPoint? right) =>
            left == right && left == six;
        BigInteger[] faultedWords = [BigInteger.One, new BigInteger(2)];
        int faultedIndex = 0;
        FaultAttackResult faulted = RecoverWithScalarCandidates(
            new FaultOracle(6, 3, fault: faultAtSix), six,
            rawDraw: () => faultedWords[faultedIndex++], trialsPerStage: 2);
        EcPoint ten = Curves.Weierstrass.Scale(point, 10)!.Value;
        EcPoint publicNine = Curves.Weierstrass.Scale(point, 9)!.Value;
        bool twoStageFault(EcPoint? left, EcPoint? right) =>
            left == right && (left == three || left == ten);
        BigInteger[] twoStageWords = [(BigInteger.One << FullWidthBits) - 1,
            BigInteger.Zero, BigInteger.One];
        int twoStageIndex = 0;
        FaultAttackResult twoStage = RecoverWithScalarCandidates(
            new FaultOracle(9, 4, fault: twoStageFault), publicNine,
            rawDraw: () => twoStageWords[twoStageIndex++], trialsPerStage: 3);
        byte[] allOnes = new byte[16];
        Array.Fill(allOnes, (byte)0xff);
        byte[] topAndLow = new byte[16];
        topAndLow[0] = 0xe1;
        topAndLow[15] = 0x7f;
        return string.Join("\n", recovered.Recovered, recovered.OracleQueries,
            recovered.CandidatePoints, recovered.UsedOfflineFallback,
            SampleNonzeroScalar(() => BigInteger.Zero), exhausted,
            earlyDraws, exhaustedDraws, stageExhausted,
            skipped.Recovered, skipped.OracleQueries, skipped.CandidatePoints,
            faulted.Recovered, faulted.OracleQueries, faulted.CandidatePoints,
            twoStage.Recovered, twoStage.OracleQueries,
            twoStage.CandidatePoints, twoStageIndex,
            DecodeMaskedRawScalar(allOnes), DecodeMaskedRawScalar(topAndLow));
    }

    internal static string FullWidthControlledVector()
    {
        // Every wrong branch faults at its next doubling; the secret's true
        // prefix never does. The mixed-bit case rejects one raw word before
        // each acceptance, exercising all 123 stage source boundaries.
        List<string> vector = [];
        BigInteger mixed = BigInteger.Zero;
        for (int position = 0; position < 121; position += 2)
            mixed |= BigInteger.One << position;
        foreach (BigInteger interior in new[] { BigInteger.Zero, mixed })
        {
            HashSet<EcPoint> wrongBranches = [];
            HashSet<EcPoint> earlyWrongBranches = [];
            EcPoint prefixPoint = Curves.BasePoint;
            for (int stage = 0; stage < FullWidthBits - 2; stage++)
            {
                EcPoint doubled = Curves.Weierstrass.Add(prefixPoint, prefixPoint)!.Value;
                EcPoint added = Curves.Weierstrass.Add(doubled, Curves.BasePoint)!.Value;
                int bit = (int)((interior >> (122 - stage)) & BigInteger.One);
                EcPoint wrong = bit == 0 ? added : doubled;
                wrongBranches.Add(wrong);
                if (stage < 60) earlyWrongBranches.Add(wrong);
                prefixPoint = bit == 0 ? doubled : added;
            }
            bool controlledFault(EcPoint? left, EcPoint? right) =>
                left.HasValue && left == right && wrongBranches.Contains(left.Value);
            foreach (int finalBit in new[] { 0, 1 })
            {
                BigInteger secret = (BigInteger.One << 124) | (interior << 1) | finalBit;
                EcPoint publicPoint = Curves.Weierstrass.Scale(Curves.BasePoint, secret)!.Value;
                int rawDraws = 0;
                bool rejectFirst = interior != BigInteger.Zero;
                FaultAttackResult result = RecoverWithScalarCandidates(
                    new FaultOracle(secret, FullWidthBits, fixedFraming: true,
                        fault: controlledFault), publicPoint,
                    rawDraw: () =>
                    {
                        rawDraws++;
                        return rejectFirst && (rawDraws & 1) == 1
                            ? Curves.BaseOrder - 1 : BigInteger.Zero;
                    },
                    trialsPerStage: 1);
                int expectedRawDraws = rejectFirst ? 246 : 123;
                if (result.Recovered != secret || result.OracleQueries != 123 ||
                    result.CandidatePoints != 123 || rawDraws != expectedRawDraws ||
                    result.UsedOfflineFallback)
                    throw new InvalidOperationException("Controlled full-width route failed.");
                vector.AddRange([result.Recovered.ToString(),
                    result.OracleQueries.ToString(),
                    result.CandidatePoints.ToString(), rawDraws.ToString()]);
            }
            BigInteger abortSecret = (BigInteger.One << 124) | (interior << 1);
            EcPoint abortPublic = Curves.Weierstrass.Scale(Curves.BasePoint, abortSecret)!.Value;
            FaultOracle abortOracle = new(abortSecret, FullWidthBits,
                fixedFraming: true, fault: controlledFault);
            int abortDraws = 0;
            try
            {
                RecoverWithScalarCandidates(abortOracle, abortPublic,
                    rawDraw: () =>
                    {
                        abortDraws++;
                        return abortDraws <= 60
                            ? BigInteger.Zero : Curves.BaseOrder - 1;
                    },
                    trialsPerStage: 1);
                throw new InvalidOperationException("Controlled sampler abort was not reached.");
            }
            catch (InvalidOperationException error) when
                (error.Message == "Bounded nonzero-scalar sampler exhausted.")
            {
                if (abortOracle.Queries != 60 || abortDraws != 60 + RawDrawsPerTrial)
                    throw new InvalidOperationException("Controlled sampler abort counted incorrectly.");
                vector.AddRange([abortOracle.Queries.ToString(), abortDraws.ToString()]);
            }
            bool earlyFault(EcPoint? left, EcPoint? right) =>
                left.HasValue && left == right && earlyWrongBranches.Contains(left.Value);
            FaultOracle exhaustedOracle = new(abortSecret, FullWidthBits,
                fixedFraming: true, fault: earlyFault);
            int exhaustedDraws = 0;
            try
            {
                RecoverWithScalarCandidates(exhaustedOracle, abortPublic,
                    rawDraw: () => { exhaustedDraws++; return BigInteger.Zero; },
                    trialsPerStage: 1);
                throw new InvalidOperationException("Controlled stage exhaustion was not reached.");
            }
            catch (InvalidOperationException error) when
                (error.Message == "Bounded scalar-candidate stage exhausted.")
            {
                if (exhaustedOracle.Queries != 60 || exhaustedDraws != 61)
                    throw new InvalidOperationException("Controlled stage exhaustion counted incorrectly.");
                vector.AddRange([exhaustedOracle.Queries.ToString(), exhaustedDraws.ToString()]);
            }
            EcPoint wrongPublic = Curves.Weierstrass.Scale(Curves.BasePoint,
                abortSecret + 2)!.Value;
            FaultOracle finalOracle = new(abortSecret, FullWidthBits,
                fixedFraming: true, fault: controlledFault);
            int finalDraws = 0;
            try
            {
                RecoverWithScalarCandidates(finalOracle, wrongPublic,
                    rawDraw: () => { finalDraws++; return BigInteger.Zero; },
                    trialsPerStage: 1);
                throw new InvalidOperationException("Controlled final-bit failure was not reached.");
            }
            catch (InvalidOperationException error) when
                (error.Message == "Public key did not resolve last bit.")
            {
                if (finalOracle.Queries != 123 || finalDraws != 123)
                    throw new InvalidOperationException("Controlled final-bit failure counted incorrectly.");
                vector.AddRange([finalOracle.Queries.ToString(), finalDraws.ToString()]);
            }
        }
        return string.Join("\n", vector);
    }

    private static BigInteger CompleteSuffix(IReadOnlyList<int> prefix, int bits,
        EcPoint publicPoint, int maxUnknownBits, bool manual = false)
    {
        int remaining = bits - prefix.Count;
        if (remaining > maxUnknownBits)
            throw new InvalidOperationException("Offline suffix exceeds the configured BSGS width.");
        BigInteger prefixValue = BigInteger.Zero;
        foreach (int bit in prefix) prefixValue = (prefixValue << 1) | bit;
        BigInteger fixedPart = prefixValue << remaining;
        if (fixedPart >= Curves.BaseOrder)
            throw new InvalidOperationException("Known prefix exceeds the canonical scalar range.");
        BigInteger upper = BigInteger.Min((BigInteger.One << remaining) - 1,
            Curves.BaseOrder - 1 - fixedPart);
        EcPoint? target = Curves.Weierstrass.Add(publicPoint,
            Curves.Weierstrass.Negate(Curves.Weierstrass.Scale(Curves.BasePoint, fixedPart)));
        BigInteger recovered = fixedPart + EcBoundedLog.Find(Curves.BasePoint, target,
            upper, manualTable: manual);
        if (Curves.Weierstrass.Scale(Curves.BasePoint, recovered) != publicPoint)
            throw new InvalidOperationException("Offline completion failed its public-point check.");
        return recovered;
    }
    public static FaultAttackResult Solve(bool manual = false)
    {
        EcPoint publicPoint = Curves.Weierstrass.Scale(Curves.BasePoint, Secret)!.Value;
        return Recover(new FaultOracle(Secret, SecretBits, manual), publicPoint, manual: manual);
    }
    private static bool BoundedSearchExhausts(EcPoint publicPoint)
    {
        try
        {
            Recover(new FaultOracle(Secret, SecretBits), publicPoint, 2,
                offlineFallback: false);
            return false;
        }
        catch (InvalidOperationException error) when (error.Message.StartsWith("No discriminating point"))
        {
            return true;
        }
    }
    internal static bool OfflineFallbackFixture()
    {
        EcPoint publicPoint = Curves.Weierstrass.Scale(Curves.BasePoint, Secret)!.Value;
        FaultAttackResult completed = Recover(new FaultOracle(Secret, SecretBits),
            publicPoint, 2);
        FaultAttackResult manualCompleted = Recover(
            new FaultOracle(Secret, SecretBits, manual: true), publicPoint, 2,
            manual: true);
        EcPoint? target = Curves.Weierstrass.Scale(Curves.BasePoint, 73);
        bool rejectsShortInterval = false;
        try { EcBoundedLog.Find(Curves.BasePoint, target, 20); }
        catch (InvalidOperationException) { rejectsShortInterval = true; }
        return completed.Recovered == Secret && completed.UsedOfflineFallback &&
            completed.OracleQueries == 0 &&
            manualCompleted.Recovered == Secret && manualCompleted.UsedOfflineFallback &&
            manualCompleted.OracleQueries == 0 &&
            EcBoundedLog.ManualTableCollisionFixture() &&
            EcBoundedLog.Find(Curves.BasePoint, null, 127) == 0 &&
            EcBoundedLog.Find(Curves.BasePoint, target, 127) == 73 &&
            EcBoundedLog.Find(Curves.BasePoint, target, 127, manualTable: true) == 73 &&
            CompleteSuffix([1], 32,
                Curves.Weierstrass.Scale(Curves.BasePoint, BigInteger.One << 31)!.Value,
                32) == (BigInteger.One << 31) &&
            CompleteSuffix([1], 32,
                Curves.Weierstrass.Scale(Curves.BasePoint,
                    (BigInteger.One << 32) - 1)!.Value,
                32) == (BigInteger.One << 32) - 1 &&
            rejectsShortInterval;
    }
    public static bool Challenge66()
    {
        FaultAttackResult result = Solve();
        return result.Recovered == Secret && BoundedSearchExhausts(result.Public) &&
            Trace(58, 6).SequenceEqual(new (BigInteger, BigInteger)[]
        { (1,1),(2,1),(3,3),(6,1),(7,7),(14,14),(28,1),(29,29) }) &&
            Trace(62, 6).SequenceEqual(new (BigInteger, BigInteger)[]
        { (1,1),(2,1),(3,3),(6,1),(7,7),(14,1),(15,15),(30,1),(31,31) });
    }
}
