namespace Cryptopals.Set7;

/// <summary>Two-byte literal/match tokens over a 255-byte LZ77 window.</summary>
public static class LzssManual
{
    private static int Triple(ReadOnlySpan<byte> input, int index) =>
        (input[index] << 16) | (input[index + 1] << 8) | input[index + 2];

    public static byte[] Compress(ReadOnlySpan<byte> input)
    {
        List<byte> output = [];
        Dictionary<int, List<int>> positions = [];
        int index = 0;
        while (index < input.Length)
        {
            int bestLength = 0, bestDistance = 0;
            if (index + 3 <= input.Length && positions.TryGetValue(Triple(input, index), out var starts))
            {
                foreach (int start in starts)
                {
                    int distance = index - start;
                    if (distance > 255) continue;
                    int length = 3, limit = Math.Min(255, input.Length - index);
                    while (length < limit && input[start + length] == input[index + length]) length++;
                    if (length > bestLength) (bestLength, bestDistance) = (length, distance);
                }
            }
            int count = bestLength >= 3 ? bestLength : 1;
            if (bestLength >= 3)
            {
                output.Add((byte)bestLength);
                output.Add((byte)bestDistance);
            }
            else
            {
                output.Add(0);
                output.Add(input[index]);
            }
            for (int position = index; position < index + count; position++)
            {
                if (position + 3 > input.Length) continue;
                int triple = Triple(input, position);
                if (!positions.TryGetValue(triple, out var list))
                    positions[triple] = list = [];
                list.Add(position);
            }
            index += count;
        }
        return output.ToArray();
    }

    public static byte[] Decompress(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length % 2 != 0) throw new ArgumentException("LZSS token stream must have even length.");
        List<byte> output = [];
        for (int index = 0; index < encoded.Length; index += 2)
        {
            int length = encoded[index], value = encoded[index + 1];
            if (length == 0) output.Add((byte)value);
            else if (length >= 3 && value >= 1 && value <= output.Count)
                for (int count = 0; count < length; count++) output.Add(output[^value]);
            else throw new ArgumentException("Invalid LZSS match token.");
        }
        return output.ToArray();
    }
}
