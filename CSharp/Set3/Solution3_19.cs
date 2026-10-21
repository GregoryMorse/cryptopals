using Cryptopals.Set1;

namespace Cryptopals.Set3;

public sealed class FixedNonceCtrService
{
    private readonly byte[] _key;
    private readonly ulong _nonce;

    public FixedNonceCtrService(byte[]? key = null, ulong nonce = 0)
    {
        _key = key is null ? new SecureEntropy().Bytes(16) : (byte[])key.Clone();
        if (_key.Length != 16)
            throw new ArgumentException("Use a 16-byte key.");
        _nonce = nonce;
    }

    public byte[][] EncryptMany(IEnumerable<byte[]> messages) =>
        messages.Select(message => Solution3_18.Crypt(message, _key, _nonce)).ToArray();

    public byte[][] EncryptManyManual(IEnumerable<byte[]> messages)
    {
        var answers = new List<byte[]>();
        foreach (byte[] message in messages)
            answers.Add(Solution3_18.CryptManual(message, _key, _nonce));
        return [.. answers];
    }
}

public sealed record ColumnGuess(int Position, byte Key, int Samples, long Margin);
public sealed record CtrRecovery(
    byte[] Keystream, byte[][] Plaintexts, ColumnGuess[] Columns, int[] CribPositions);

public sealed class SubstitutionAttacker
{
    private readonly byte[][] _ciphertexts;
    private readonly Dictionary<int, byte> _known = [];
    private readonly bool _manual;

    public SubstitutionAttacker(IEnumerable<byte[]> ciphertexts, bool manual = false)
    {
        _ciphertexts = ciphertexts.Select(row => (byte[])row.Clone()).ToArray();
        if (_ciphertexts.Length == 0 || _ciphertexts.Max(row => row.Length) == 0)
            throw new ArgumentException("Supply at least one nonempty ciphertext.");
        _manual = manual;
    }

    public void AddCrib(int line, int offset, byte[] plaintext)
    {
        if (line < 0 || line >= _ciphertexts.Length)
            throw new ArgumentException("Crib line is outside the intercepted messages.");
        byte[] row = _ciphertexts[line];
        if (plaintext.Length == 0 || offset < 0 || offset > row.Length - plaintext.Length)
            throw new ArgumentException("Crib must fit within its intercepted ciphertext.");
        var inferred = new Dictionary<int, byte>();
        for (int index = 0; index < plaintext.Length; index++)
        {
            int position = offset + index;
            byte value = (byte)(row[position] ^ plaintext[index]);
            if (_known.TryGetValue(position, out byte earlier) && earlier != value)
                throw new ArgumentException("Crib conflicts with an earlier plaintext assumption.");
            inferred[position] = value;
        }
        foreach (var pair in inferred)
            _known[pair.Key] = pair.Value;
    }

    public CtrRecovery Recover()
    {
        ColumnGuess[] columns = _manual
            ? Solution3_19.EstimateColumnsManual(_ciphertexts, _ciphertexts.Max(row => row.Length))
            : Solution3_19.EstimateColumns(_ciphertexts, _ciphertexts.Max(row => row.Length));
        byte[] stream = new byte[columns.Length];
        for (int index = 0; index < columns.Length; index++)
            stream[index] = _known.GetValueOrDefault(columns[index].Position, columns[index].Key);
        byte[][] plaintexts = _manual ? Solution3_19.DecryptRowsManual(_ciphertexts, stream)
            : Solution3_19.DecryptRows(_ciphertexts, stream);
        return new(stream, plaintexts, columns,
            _known.Keys.Order().ToArray());
    }
}

public static class Solution3_19
{
    // Only two records reach byte 34; this human language assumption resolves the tail.
    public static readonly (int Line, int Offset, byte[] Text)[] DefaultCribs =
        [(37, 34, "urn,"u8.ToArray())];

    public static long ColumnScore(byte[] column, byte key, bool first = false)
    {
        long score = 0;
        foreach (byte value in column)
        {
            int plaintext = value ^ key;
            score += Solution1_3.ByteScore((byte)plaintext);
            if (first)
                score += plaintext is >= 65 and <= 90 ? 100
                    : plaintext is >= 97 and <= 122 ? -100 : 0;
        }
        return score;
    }

    public static ColumnGuess[] EstimateColumns(byte[][] ciphertexts, int width)
    {
        if (ciphertexts.Length == 0 || width < 1 || width > ciphertexts.Max(row => row.Length))
            throw new ArgumentException("Supply ciphertexts and a nonempty observable width.");
        var answers = new ColumnGuess[width];
        for (int position = 0; position < width; position++)
        {
            byte[] column = ciphertexts.Where(row => position < row.Length)
                .Select(row => row[position]).ToArray();
            var ranked = Enumerable.Range(0, 256)
                .Select(key => (Key: (byte)key, Score: ColumnScore(column, (byte)key, position == 0)))
                .OrderByDescending(candidate => candidate.Score).ThenBy(candidate => candidate.Key)
                .ToArray();
            answers[position] = new(position, ranked[0].Key, column.Length,
                ranked[0].Score - ranked[1].Score);
        }
        return answers;
    }

    public static ColumnGuess[] EstimateColumnsManual(byte[][] ciphertexts, int width)
    {
        if (ciphertexts.Length == 0 || width < 1 || width > ciphertexts.Max(row => row.Length))
            throw new ArgumentException("Supply ciphertexts and a nonempty observable width.");
        var answers = new ColumnGuess[width];
        for (int position = 0; position < width; position++)
        {
            var column = new List<byte>();
            foreach (byte[] row in ciphertexts)
                if (position < row.Length)
                    column.Add(row[position]);
            byte[] values = [.. column];
            int best = -1, second = -1;
            long bestScore = 0, secondScore = 0;
            for (int key = 0; key < 256; key++)
            {
                long score = ColumnScore(values, (byte)key, position == 0);
                if (best < 0 || score > bestScore)
                {
                    second = best;
                    secondScore = bestScore;
                    best = key;
                    bestScore = score;
                }
                else if (second < 0 || score > secondScore)
                {
                    second = key;
                    secondScore = score;
                }
            }
            answers[position] = new(position, (byte)best, column.Count,
                bestScore - secondScore);
        }
        return answers;
    }

    public static byte[][] DecryptRows(byte[][] ciphertexts, byte[] stream) =>
        ciphertexts.Select(row => row.Take(stream.Length)
            .Select((value, index) => (byte)(value ^ stream[index])).ToArray()).ToArray();

    public static byte[][] DecryptRowsManual(byte[][] ciphertexts, byte[] stream)
    {
        byte[][] answers = new byte[ciphertexts.Length][];
        for (int row = 0; row < ciphertexts.Length; row++)
        {
            int length = Math.Min(ciphertexts[row].Length, stream.Length);
            answers[row] = new byte[length];
            for (int index = 0; index < length; index++)
                answers[row][index] = (byte)(ciphertexts[row][index] ^ stream[index]);
        }
        return answers;
    }

    public static byte[][] ReadBase64LinesManual(string path)
    {
        string[] lines = File.ReadAllLines(path);
        byte[][] messages = new byte[lines.Length][];
        for (int index = 0; index < lines.Length; index++)
            messages[index] = Solution1_1.DecodeBase64Manual(lines[index]);
        return messages;
    }

    public static CtrRecovery Solve(string? path = null)
    {
        byte[] key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        byte[][] messages = ChallengeData.ReadBase64Lines(path ?? ChallengeData.PathTo("19.txt"));
        var attacker = new SubstitutionAttacker(new FixedNonceCtrService(key).EncryptMany(messages));
        foreach (var (line, offset, text) in DefaultCribs)
            attacker.AddCrib(line, offset, text);
        return attacker.Recover();
    }

    public static CtrRecovery SolveManual(string? path = null)
    {
        byte[] key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        byte[][] messages = ReadBase64LinesManual(path ?? ChallengeData.PathTo("19.txt"));
        var attacker = new SubstitutionAttacker(
            new FixedNonceCtrService(key).EncryptManyManual(messages), manual: true);
        foreach (var (line, offset, text) in DefaultCribs)
            attacker.AddCrib(line, offset, text);
        return attacker.Recover();
    }

    public static bool Challenge19()
    {
        var result = Solve();
        var manual = SolveManual();
        byte[][] messages = ChallengeData.ReadBase64Lines(ChallengeData.PathTo("19.txt"));
        return result.Plaintexts.Zip(messages).All(pair => pair.First.SequenceEqual(pair.Second))
            && manual.Plaintexts.Zip(messages).All(pair => pair.First.SequenceEqual(pair.Second))
            && manual.Keystream.SequenceEqual(result.Keystream)
            && manual.Columns.SequenceEqual(result.Columns);
    }
}
