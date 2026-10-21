using System.Numerics;

namespace Cryptopals.Set5;

public interface IDhRelay
{
    byte[][] Intercepted { get; }
    DhGroup Negotiate(DhGroup group);
    BigInteger ToBob(BigInteger value);
    BigInteger ToAlice(BigInteger value);
    Packet Relay(Packet packet, bool fromAlice);
}

public sealed class PublicKeyMitm : IDhRelay
{
    private BigInteger? _modulus;
    private readonly bool _manual;
    public PublicKeyMitm(bool manual = false) => _manual = manual;
    private readonly List<byte[]> _intercepted = [];
    public byte[][] Intercepted => _intercepted.Select(data => (byte[])data.Clone()).ToArray();
    public DhGroup Negotiate(DhGroup group) { _modulus = group.Modulus; return group; }
    public BigInteger ToBob(BigInteger value) =>
        _modulus ?? throw new ArgumentException("Observe the group before replacing public values.");
    public BigInteger ToAlice(BigInteger value) => ToBob(value);
    public Packet Relay(Packet packet, bool fromAlice)
    {
        byte[] key = _manual ? Solution5_33.SessionKeyManual(0) : Solution5_33.SessionKey(0);
        _intercepted.Add(_manual ? Solution5_33.OpenPacketManual(packet, key)
            : Solution5_33.OpenPacket(packet, key));
        return packet;
    }
}

public sealed record EchoExchange(Packet Request, Packet Reply, byte[] BobReceived, byte[] Echoed, byte[][] Intercepted);

public static class Solution5_34
{
    public static byte[] Message => "Meet me at the public Cryptopals classroom."u8.ToArray();

    public static EchoExchange Exchange(
        byte[] message, DhGroup? group = null, BigInteger? alicePrivate = null, BigInteger? bobPrivate = null,
        IEntropy? aliceEntropy = null, IEntropy? bobEntropy = null, IDhRelay? relay = null,
        bool hardened = false, bool manual = false)
    {
        group ??= Solution5_33.DefaultGroup;
        var alice = new DhParticipant(group, alicePrivate, aliceEntropy, hardened, manual);
        DhGroup bobGroup = relay?.Negotiate(group) ?? group;
        var bob = new DhParticipant(bobGroup, bobPrivate, bobEntropy, hardened, manual);
        bob.AcceptPeer(relay?.ToBob(alice.Public) ?? alice.Public);
        alice.AcceptPeer(relay?.ToAlice(bob.Public) ?? bob.Public);
        Packet request = alice.Seal(message);
        byte[] received = bob.Open(relay?.Relay(request, true) ?? request);
        Packet reply = bob.Seal(received);
        byte[] echoed = alice.Open(relay?.Relay(reply, false) ?? reply);
        return new(request, reply, received, echoed, relay?.Intercepted ?? []);
    }

    public static EchoExchange FixtureExchange(
        IDhRelay? relay = null, int alicePrivate = 17, int bobPrivate = 29,
        byte[]? message = null, DhGroup? group = null, bool hardened = false, bool manual = false) =>
        Exchange(message ?? Message, group, alicePrivate, bobPrivate,
            new FixtureEntropy("DH Alice"u8.ToArray()), new FixtureEntropy("DH Bob"u8.ToArray()),
            relay, hardened, manual);

    public static EchoExchange Solve() => FixtureExchange(new PublicKeyMitm());
    public static bool Challenge34()
    {
        var honest = FixtureExchange();
        var attacked = Solve();
        var manualHonest = FixtureExchange(manual: true);
        var manualAttacked = FixtureExchange(new PublicKeyMitm(manual: true), manual: true);
        bool same(EchoExchange left, EchoExchange right) =>
            left.Request.IV.SequenceEqual(right.Request.IV)
            && left.Request.Ciphertext.SequenceEqual(right.Request.Ciphertext)
            && left.Reply.IV.SequenceEqual(right.Reply.IV)
            && left.Reply.Ciphertext.SequenceEqual(right.Reply.Ciphertext)
            && left.BobReceived.SequenceEqual(right.BobReceived)
            && left.Echoed.SequenceEqual(right.Echoed)
            && left.Intercepted.Length == right.Intercepted.Length
            && left.Intercepted.Zip(right.Intercepted)
                .All(pair => pair.First.SequenceEqual(pair.Second));
        return same(manualHonest, honest) && same(manualAttacked, attacked)
            && honest.Echoed.SequenceEqual(Message) && attacked.Echoed.SequenceEqual(Message)
            && attacked.BobReceived.SequenceEqual(Message) && attacked.Intercepted.Length == 2
            && attacked.Intercepted.All(data => data.SequenceEqual(Message));
    }
}
