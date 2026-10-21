using System.Text;
using System.Text.RegularExpressions;
using Cryptopals.Set1;
using Cryptopals.Set2;

namespace Cryptopals.Set7;

public sealed record PacketV1(byte[] Message, byte[] Iv, byte[] Tag);
public sealed record PacketV2(byte[] Message, byte[] Tag);
public sealed record Transfer(int Source, int Destination, int Amount);
public sealed record ForgeryResult(bool VariableIvAccepted, bool LengthExtensionAccepted,
    Transfer VariableIvTransfer, Transfer AppendedTransfer);

/// <summary>The key-holding service verifies a packet before parsing transfers.</summary>
public sealed class BankServer
{
    private static readonly Regex Single = new(@"from=(\d+)&to=(\d+)&amount=(\d+)", RegexOptions.CultureInvariant);
    private static readonly Regex Owner = new(@"from=(\d+)&tx_list=", RegexOptions.CultureInvariant);
    private static readonly Regex Item = new(@"(\d+):(\d+)", RegexOptions.CultureInvariant);
    private readonly byte[] _key;
    private readonly bool _manual;
    public List<Transfer> Ledger { get; } = [];

    public BankServer(byte[]? key = null, bool manual = false)
    {
        _key = key is null ? Solution7_49.Key.ToArray() : (byte[])key.Clone();
        _manual = manual;
    }
    private byte[] Tag(byte[] message, byte[] iv) =>
        _manual ? CbcMac.ComputeManual(message, _key, iv) : CbcMac.Compute(message, _key, iv);

    public bool Execute(PacketV1 packet)
    {
        if (!Tag(packet.Message, packet.Iv).SequenceEqual(packet.Tag)) return false;
        if (_manual)
        {
            try { Ledger.Add(ParseSingleManual(packet.Message)); }
            catch (ArgumentException) { return false; }
            return true;
        }
        Match match = Single.Match(Encoding.ASCII.GetString(packet.Message));
        if (!match.Success || match.Index != 0) return false;
        Ledger.Add(new(Parse(match, 1), Parse(match, 2), Parse(match, 3)));
        return true;
    }

    public bool Execute(PacketV2 packet)
    {
        if (!Tag(packet.Message, CbcMac.ZeroIv).SequenceEqual(packet.Tag)) return false;
        if (_manual)
        {
            try
            {
                var (sourceManual, transfers) = ParseBatchManual(packet.Message);
                foreach (var (destination, amount) in transfers)
                    Ledger.Add(new(sourceManual, destination, amount));
            }
            catch (ArgumentException) { return false; }
            return true;
        }
        string message = Encoding.ASCII.GetString(packet.Message);
        Match owner = Owner.Match(message);
        if (!owner.Success || owner.Index != 0) return false;
        int source = Parse(owner, 1);
        foreach (Match item in Item.Matches(message))
            Ledger.Add(new(source, Parse(item, 1), Parse(item, 2)));
        return true;
    }

    private static int Expect(ReadOnlySpan<byte> data, int offset, ReadOnlySpan<byte> literal)
    {
        foreach (byte value in literal)
        {
            if (offset >= data.Length || data[offset] != value)
                throw new ArgumentException("Malformed bank request.");
            offset++;
        }
        return offset;
    }

    private static int Decimal(ReadOnlySpan<byte> data, ref int offset)
    {
        if (offset >= data.Length || data[offset] < (byte)'0' || data[offset] > (byte)'9')
            throw new ArgumentException("Expected decimal integer.");
        int value = 0;
        while (offset < data.Length && data[offset] >= (byte)'0' && data[offset] <= (byte)'9')
        {
            int digit = data[offset++] - (byte)'0';
            if (value > (int.MaxValue - digit) / 10)
                throw new ArgumentException("Bank amount exceeds supported range.");
            value = value * 10 + digit;
        }
        return value;
    }

    private static Transfer ParseSingleManual(ReadOnlySpan<byte> message)
    {
        int offset = Expect(message, 0, "from="u8);
        int source = Decimal(message, ref offset);
        offset = Expect(message, offset, "&to="u8);
        int destination = Decimal(message, ref offset);
        offset = Expect(message, offset, "&amount="u8);
        int amount = Decimal(message, ref offset);
        return new(source, destination, amount);
    }

    private static (int Source, List<(int Destination, int Amount)> Transfers) ParseBatchManual(
        ReadOnlySpan<byte> message)
    {
        int offset = Expect(message, 0, "from="u8);
        int source = Decimal(message, ref offset);
        offset = Expect(message, offset, "&tx_list="u8);
        List<(int Destination, int Amount)> transfers = [];
        while (offset < message.Length)
        {
            if (message[offset] < (byte)'0' || message[offset] > (byte)'9')
            {
                offset++;
                continue;
            }
            int start = offset;
            try
            {
                int destination = Decimal(message, ref offset);
                offset = Expect(message, offset, ":"u8);
                int amount = Decimal(message, ref offset);
                transfers.Add((destination, amount));
            }
            catch (ArgumentException) { offset = start + 1; }
        }
        return (source, transfers);
    }

    private static int Parse(Match match, int group) =>
        int.Parse(match.Groups[group].Value, System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>A client can request tags only for an account it controls.</summary>
public sealed class BankClient(int account, byte[]? key = null, bool manual = false)
{
    private readonly byte[] _key = key is null ? Solution7_49.Key.ToArray() : (byte[])key.Clone();

    public PacketV1 Transfer(int destination, int amount, byte[] iv)
    {
        byte[] raw = Encoding.ASCII.GetBytes($"from={account}&to={destination}&amount={amount}");
        byte[] message = manual ? Solution2_9.PadManual(raw) : Solution2_9.Pad(raw);
        byte[] tag = manual ? CbcMac.ComputeManual(message, _key, iv) : CbcMac.Compute(message, _key, iv);
        return new(message, (byte[])iv.Clone(), tag);
    }

    private static bool ValidTransactionChars(string transactions)
    {
        if (transactions.Length == 0) return false;
        foreach (char value in transactions)
            if (value is not (>= '0' and <= '9') and not ':' and not ';') return false;
        return true;
    }

    public PacketV2 Batch(string transactions)
    {
        if (manual ? !ValidTransactionChars(transactions)
            : !Regex.IsMatch(transactions, @"\A[0-9:;]+\z", RegexOptions.CultureInvariant))
            throw new ArgumentException("Transaction list contains unsupported characters.");
        byte[] raw = Encoding.ASCII.GetBytes($"from={account}&tx_list={transactions}");
        byte[] message = manual ? Solution2_9.PadManual(raw) : Solution2_9.Pad(raw);
        byte[] tag = manual ? CbcMac.ComputeManual(message, _key, CbcMac.ZeroIv)
            : CbcMac.Compute(message, _key, CbcMac.ZeroIv);
        return new(message, tag);
    }
}

public static class CbcMacAttacker
{
    public static PacketV1 ReplaceFirstBlock(PacketV1 packet, byte[] replacement)
    {
        if (replacement.Length != CbcMac.BlockSize)
            throw new ArgumentException("Replacement must be exactly one block.");
        byte[] delta = Solution1_2.FixedXor(packet.Message[..CbcMac.BlockSize], replacement);
        byte[] iv = Solution1_2.FixedXor(packet.Iv, delta);
        return new([.. replacement, .. packet.Message[CbcMac.BlockSize..]], iv, packet.Tag);
    }

    public static PacketV1 ReplaceFirstBlockManual(PacketV1 packet, byte[] replacement)
    {
        if (replacement.Length != CbcMac.BlockSize)
            throw new ArgumentException("Replacement must be exactly one block.");
        byte[] iv = new byte[CbcMac.BlockSize];
        for (int index = 0; index < CbcMac.BlockSize; index++)
            iv[index] = (byte)(packet.Iv[index] ^ packet.Message[index] ^ replacement[index]);
        return new([.. replacement, .. packet.Message[CbcMac.BlockSize..]], iv, packet.Tag);
    }

    public static PacketV2 LengthExtendManual(PacketV2 victim, PacketV2 controlled)
    {
        byte[] bridge = new byte[CbcMac.BlockSize];
        for (int index = 0; index < CbcMac.BlockSize; index++)
            bridge[index] = (byte)(controlled.Message[index] ^ victim.Tag[index]);
        return new([.. victim.Message, .. bridge, .. controlled.Message[CbcMac.BlockSize..]], controlled.Tag);
    }

    public static PacketV2 LengthExtend(PacketV2 victim, PacketV2 controlled)
    {
        byte[] bridge = Solution1_2.FixedXor(controlled.Message[..CbcMac.BlockSize], victim.Tag);
        return new([.. victim.Message, .. bridge, .. controlled.Message[CbcMac.BlockSize..]], controlled.Tag);
    }
}

public static class Solution7_49
{
    public static readonly byte[] Key = "YELLOW SUBMARINE"u8.ToArray();
    public const int Victim = 1;
    public const int Attacker = 3;
    public const int Jackpot = 1_000_000;

    private static readonly Lazy<ForgeryResult> Cached = new(Compute);
    public static ForgeryResult Solve() => Cached.Value;

    private static readonly Lazy<ForgeryResult> CachedManual = new(() => Compute(manual: true));
    public static ForgeryResult SolveManual() => CachedManual.Value;

    private static ForgeryResult Compute() => Compute(manual: false);
    private static ForgeryResult Compute(bool manual)
    {
        var server = new BankServer(manual: manual);
        var attacker = new BankClient(Attacker, manual: manual);
        PacketV1 own = attacker.Transfer(Attacker, Jackpot,
            Convert.FromHexString("00112233445566778899aabbccddeeff"));
        byte[] wanted = (byte[])own.Message[..CbcMac.BlockSize].Clone();
        Encoding.ASCII.GetBytes("from=1").CopyTo(wanted, 0);
        bool variable = server.Execute(manual
            ? CbcMacAttacker.ReplaceFirstBlockManual(own, wanted)
            : CbcMacAttacker.ReplaceFirstBlock(own, wanted));

        PacketV2 victim = new BankClient(Victim, manual: manual).Batch("2:1");
        PacketV2 controlled = attacker.Batch("3:0;;;;;;;;;;;;;3:1000000");
        bool extension = server.Execute(manual
            ? CbcMacAttacker.LengthExtendManual(victim, controlled)
            : CbcMacAttacker.LengthExtend(victim, controlled));
        return new(variable, extension, server.Ledger[0], server.Ledger[^1]);
    }

    public static bool Challenge49()
    {
        ForgeryResult result = Solve();
        var expected = new Transfer(Victim, Attacker, Jackpot);
        return result == SolveManual()
            && result.VariableIvAccepted && result.LengthExtensionAccepted
            && result.VariableIvTransfer == expected && result.AppendedTransfer == expected;
    }
}
