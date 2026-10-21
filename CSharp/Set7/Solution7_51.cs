using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Cryptopals.Set2;
using Cryptopals.Set5;

namespace Cryptopals.Set7;

public sealed record CompressionRecovery(byte[] Stream, byte[] Cbc, int StreamQueries, int CbcQueries);

public sealed class CompressionOracle(bool cbc, byte[]? secret = null, bool manual = false,
    bool fullEncryption = false, IEntropy? entropy = null)
{
    private readonly byte[] _secret = secret is null ? Solution7_51.Cookie.ToArray() : (byte[])secret.Clone();
    private readonly IEntropy _entropy = entropy ?? new SecureEntropy();
    public int Queries { get; private set; }

    private static byte[] DecimalManual(int value)
    {
        if (value < 0) throw new ArgumentException("Length must be nonnegative.");
        if (value == 0) return [(byte)'0'];
        List<byte> reversed = [];
        while (value > 0)
        {
            reversed.Add((byte)('0' + value % 10));
            value /= 10;
        }
        byte[] result = new byte[reversed.Count];
        for (int index = 0; index < result.Length; index++)
            result[index] = reversed[result.Length - 1 - index];
        return result;
    }

    private byte[] Request(byte[] payload) => [
        .. "POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid="u8.ToArray(),
        .. _secret,
        .. "\r\nContent-Length: "u8.ToArray(),
        .. (manual ? DecimalManual(payload.Length)
            : Encoding.ASCII.GetBytes(payload.Length.ToString(System.Globalization.CultureInfo.InvariantCulture))),
        .. "\r\n\r\n"u8.ToArray(),
        .. payload];

    private byte[] Compress(byte[] payload)
    {
        byte[] request = Request(payload);
        if (manual) return LzssManual.Compress(request);
        using var destination = new MemoryStream();
        using (var compressor = new ZLibStream(destination, CompressionLevel.SmallestSize, leaveOpen: true))
            compressor.Write(request);
        return destination.ToArray();
    }

    public byte[] EncryptSample(byte[] payload, IEntropy? entropy = null)
    {
        IEntropy random = entropy ?? new SecureEntropy();
        byte[] compressed = Compress(payload);
        if (!cbc)
        {
            byte[] pad = random.Bytes(compressed.Length);
            byte[] ciphertext = new byte[compressed.Length];
            for (int index = 0; index < ciphertext.Length; index++)
                ciphertext[index] = (byte)(compressed[index] ^ pad[index]);
            return ciphertext;
        }
        byte[] key = random.Bytes(16), iv = random.Bytes(16);
        byte[] padded = manual ? Solution2_9.PadManual(compressed) : Solution2_9.Pad(compressed);
        return manual ? Solution2_10.Aes128CbcEncryptManual(padded, key, iv)
            : Solution2_10.Aes128CbcEncrypt(padded, key, iv);
    }

    public int Length(byte[] payload)
    {
        Queries++;
        if (fullEncryption) return EncryptSample(payload, _entropy).Length;
        int length = Compress(payload).Length;
        return cbc ? Solution2_9.Pad(new byte[length]).Length : length;
    }
}

public static class Solution7_51
{
    public static readonly byte[] Cookie = "TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE="u8.ToArray();
    public static readonly byte[] Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="u8.ToArray();
    private static readonly byte[][] Alignments = Enumerable.Range(0, 65).Select(AlignmentPrefix).ToArray();
    private static readonly byte[][] ManualAlignments = Enumerable.Range(0, 65).Select(AlignmentPrefixManual).ToArray();
    private static readonly Lazy<CompressionRecovery> Cached = new(Compute);

    private static byte[] AlignmentPrefix(int count)
    {
        byte[] result = new byte[count];
        for (int block = 0, offset = 0; offset < count; block++)
        {
            byte[] input = [.. "CBC alignment"u8.ToArray(), (byte)(count >> 8), (byte)count,
                (byte)(block >> 8), (byte)block];
            byte[] digest = SHA256.HashData(input);
            int length = Math.Min(digest.Length, count - offset);
            digest.AsSpan(0, length).CopyTo(result.AsSpan(offset));
            offset += length;
        }
        return result;
    }

    private static byte[] AlignmentPrefixManual(int count)
    {
        byte[] result = new byte[count];
        for (int block = 0, offset = 0; offset < count; block++)
        {
            byte[] input = [.. "CBC alignment"u8.ToArray(), (byte)(count >> 8), (byte)count,
                (byte)(block >> 8), (byte)block];
            byte[] digest = Sha256Manual.Digest(input);
            int length = Math.Min(digest.Length, count - offset);
            for (int index = 0; index < length; index++) result[offset + index] = digest[index];
            offset += length;
        }
        return result;
    }

    private static int[] ScoreManual(CompressionOracle oracle, byte[] candidate)
    {
        byte[] token = [.. "sessionid="u8.ToArray(), .. candidate];
        List<int> ordered = [];
        int total = 0, maximum = 0;
        foreach (byte[] alignment in ManualAlignments)
        {
            int value = oracle.Length([.. alignment, .. token]);
            total += value;
            if (value > maximum) maximum = value;
            int position = ordered.Count;
            while (position > 0 && ordered[position - 1] > value) position--;
            ordered.Insert(position, value);
        }
        return [total, maximum, .. ordered];
    }

    private static int[] Score(CompressionOracle oracle, byte[] candidate)
    {
        byte[] token = [.. "sessionid="u8.ToArray(), .. candidate];
        int[] lengths = Alignments.Select(prefix => oracle.Length([.. prefix, .. token])).ToArray();
        Array.Sort(lengths);
        return [lengths.Sum(), lengths[^1], .. lengths];
    }

    private static int CompareScore(int[] left, int[] right)
    {
        for (int i = 0; i < left.Length; i++)
        {
            int comparison = left[i].CompareTo(right[i]);
            if (comparison != 0) return comparison;
        }
        return 0;
    }

    public static byte[] RecoverCookie(CompressionOracle oracle, int? length = null)
    {
        int required = length ?? Cookie.Length;
        if (required < 1) throw new ArgumentException("Cookie length must be positive.");
        List<byte[]> candidates = [[]];
        for (int index = 0; index < required; index++)
        {
            var scored = candidates.SelectMany(prefix => Alphabet.Select(letter =>
            {
                byte[] candidate = [.. prefix, letter];
                return (Score: Score(oracle, candidate), Candidate: candidate);
            })).ToList();
            scored.Sort((left, right) => CompareScore(left.Score, right.Score));
            int[] best = scored[0].Score;
            candidates = scored.TakeWhile(item => CompareScore(item.Score, best) == 0)
                .Take(8).Select(item => item.Candidate).ToList();
        }
        if (candidates.Count != 1)
            throw new InvalidOperationException("Compression oracle left an unresolved candidate tie.");
        return candidates[0];
    }

    public static byte[] RecoverCookieManual(CompressionOracle oracle, int? length = null)
    {
        int required = length ?? Cookie.Length;
        if (required < 1) throw new ArgumentException("Cookie length must be positive.");
        List<byte[]> candidates = [[]];
        for (int index = 0; index < required; index++)
        {
            int[]? best = null;
            List<byte[]> winners = [];
            foreach (byte[] prefix in candidates)
                foreach (byte letter in Alphabet)
                {
                    byte[] candidate = [.. prefix, letter];
                    int[] score = ScoreManual(oracle, candidate);
                    int comparison = best is null ? -1 : CompareScore(score, best);
                    if (comparison < 0)
                    {
                        best = score;
                        winners = [candidate];
                    }
                    else if (comparison == 0 && winners.Count < 8) winners.Add(candidate);
                }
            candidates = winners;
            if (candidates.Count == 0)
                throw new InvalidOperationException("Compression oracle produced no candidate.");
        }
        if (candidates.Count != 1)
            throw new InvalidOperationException("Compression oracle left an unresolved candidate tie.");
        return candidates[0];
    }

    private static readonly Lazy<CompressionRecovery> CachedManual = new(ComputeManual);
    public static CompressionRecovery SolveManual() => CachedManual.Value;

    private static CompressionRecovery ComputeManual()
    {
        var streamOracle = new CompressionOracle(false, manual: true);
        var cbcOracle = new CompressionOracle(true, manual: true);
        byte[] stream = RecoverCookieManual(streamOracle);
        byte[] block = RecoverCookieManual(cbcOracle);
        if (!stream.SequenceEqual(Cookie) || !block.SequenceEqual(Cookie))
            throw new InvalidOperationException("Manual compression attack failed fixture verification.");
        return new(stream, block, streamOracle.Queries, cbcOracle.Queries);
    }

    public static CompressionRecovery Solve() => Cached.Value;

    private static CompressionRecovery Compute()
    {
        var streamOracle = new CompressionOracle(false);
        var cbcOracle = new CompressionOracle(true);
        byte[] stream = RecoverCookie(streamOracle);
        byte[] block = RecoverCookie(cbcOracle);
        if (!stream.SequenceEqual(Cookie) || !block.SequenceEqual(Cookie))
            throw new InvalidOperationException("Compression attack failed fixture verification.");
        return new(stream, block, streamOracle.Queries, cbcOracle.Queries);
    }

    public static bool Challenge51()
    {
        CompressionRecovery result = Solve();
        CompressionRecovery manual = SolveManual();
        return result.Stream.SequenceEqual(Cookie) && result.Cbc.SequenceEqual(Cookie)
            && manual.Stream.SequenceEqual(result.Stream) && manual.Cbc.SequenceEqual(result.Cbc)
            && manual.StreamQueries == result.StreamQueries
            && manual.CbcQueries == result.CbcQueries;
    }
}
