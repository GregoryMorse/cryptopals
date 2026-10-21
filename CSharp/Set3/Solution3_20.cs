namespace Cryptopals.Set3;

public static class Solution3_20
{
    public static CtrRecovery RecoverCommon(byte[][] ciphertexts)
    {
        if (ciphertexts.Length == 0 || ciphertexts.Min(row => row.Length) == 0)
            throw new ArgumentException("Every ciphertext must contribute a nonempty common prefix.");
        int width = ciphertexts.Min(row => row.Length);
        // Repeating-key XOR with known key length; no size inference is needed.
        ColumnGuess[] columns = Solution3_19.EstimateColumns(ciphertexts, width);
        byte[] stream = columns.Select(guess => guess.Key).ToArray();
        return new(stream, Solution3_19.DecryptRows(ciphertexts, stream), columns, []);
    }

    public static CtrRecovery RecoverCommonManual(byte[][] ciphertexts)
    {
        if (ciphertexts.Length == 0 || ciphertexts.Min(row => row.Length) == 0)
            throw new ArgumentException("Every ciphertext must contribute a nonempty common prefix.");
        int width = ciphertexts.Min(row => row.Length);
        ColumnGuess[] columns = Solution3_19.EstimateColumnsManual(ciphertexts, width);
        byte[] stream = new byte[width];
        for (int index = 0; index < width; index++)
            stream[index] = columns[index].Key;
        return new(stream, Solution3_19.DecryptRowsManual(ciphertexts, stream), columns, []);
    }

    public static CtrRecovery Solve(string? path = null)
    {
        byte[] key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        byte[][] messages = ChallengeData.ReadBase64Lines(path ?? ChallengeData.PathTo("20.txt"));
        return RecoverCommon(new FixedNonceCtrService(key).EncryptMany(messages));
    }

    public static CtrRecovery SolveManual(string? path = null)
    {
        byte[] key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        byte[][] messages = Solution3_19.ReadBase64LinesManual(
            path ?? ChallengeData.PathTo("20.txt"));
        return RecoverCommonManual(new FixedNonceCtrService(key).EncryptManyManual(messages));
    }

    public static bool Challenge20()
    {
        var result = Solve();
        var manual = SolveManual();
        byte[][] messages = ChallengeData.ReadBase64Lines(ChallengeData.PathTo("20.txt"));
        return result.Plaintexts.Zip(messages).All(pair =>
            pair.First.SequenceEqual(pair.Second.AsSpan(0, result.Keystream.Length).ToArray()))
            && manual.Keystream.SequenceEqual(result.Keystream)
            && manual.Columns.SequenceEqual(result.Columns)
            && manual.Plaintexts.Zip(result.Plaintexts)
                .All(pair => pair.First.SequenceEqual(pair.Second));
    }
}
