"""Forge CBC-MAC bank requests with a variable IV and with length extension."""

import re
from dataclasses import dataclass

from Python.Set1.Solution1_2 import fixed_xor
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set7.cbc_mac import BLOCK_SIZE, ZERO_IV, cbc_mac, cbc_mac_manual

KEY = b"YELLOW SUBMARINE"
VICTIM = 1
ATTACKER = 3
JACKPOT = 1_000_000


@dataclass(frozen=True)
class PacketV1:
    message: bytes
    iv: bytes
    tag: bytes


@dataclass(frozen=True)
class PacketV2:
    message: bytes
    tag: bytes


def _transaction_chars_manual(value: str) -> bool:
    if not value:
        return False
    for character in value:
        if character not in "0123456789:;":
            return False
    return True


def _decimal(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data) or not 48 <= data[offset] <= 57:
        raise ValueError("Expected decimal integer")
    value = 0
    while offset < len(data) and 48 <= data[offset] <= 57:
        value = value * 10 + data[offset] - 48
        offset += 1
    return value, offset


def _literal(data: bytes, offset: int, expected: bytes) -> int:
    for value in expected:
        if offset >= len(data) or data[offset] != value:
            raise ValueError("Malformed bank request")
        offset += 1
    return offset


def _parse_single_manual(message: bytes) -> tuple[int, int, int]:
    source, offset = _decimal(message, _literal(message, 0, b"from="))
    destination, offset = _decimal(message, _literal(message, offset, b"&to="))
    amount, _ = _decimal(message, _literal(message, offset, b"&amount="))
    return source, destination, amount


def _parse_batch_manual(message: bytes) -> tuple[int, list[tuple[int, int]]]:
    source, offset = _decimal(message, _literal(message, 0, b"from="))
    offset = _literal(message, offset, b"&tx_list=")
    transfers: list[tuple[int, int]] = []
    while offset < len(message):
        if not 48 <= message[offset] <= 57:
            offset += 1
            continue
        try:
            destination, colon = _decimal(message, offset)
            amount, end = _decimal(message, _literal(message, colon, b":"))
        except ValueError:
            offset += 1
            continue
        transfers.append((destination, amount))
        offset = end
    return source, transfers


class BankServer:
    """The private-key owner. Accepted transfers are recorded for inspection."""

    def __init__(self, key: bytes = KEY, *, manual: bool = False):
        self._key = key
        self._manual = manual
        self.ledger: list[tuple[int, int, int]] = []

    def _tag(self, message: bytes, iv: bytes) -> bytes:
        function = cbc_mac_manual if self._manual else cbc_mac
        return function(message, self._key, iv)

    def execute_v1(self, packet: PacketV1) -> bool:
        if self._tag(packet.message, packet.iv) != packet.tag:
            return False
        if self._manual:
            try:
                transfer = _parse_single_manual(packet.message)
            except ValueError:
                return False
        else:
            match = re.match(rb"from=(\d+)&to=(\d+)&amount=(\d+)", packet.message)
            if match is None:
                return False
            transfer = tuple(map(int, match.groups()))
        self.ledger.append(transfer)
        return True

    def execute_v2(self, packet: PacketV2) -> bool:
        if self._tag(packet.message, ZERO_IV) != packet.tag:
            return False
        if self._manual:
            try:
                source, transfers = _parse_batch_manual(packet.message)
            except ValueError:
                return False
        else:
            owner = re.match(rb"from=(\d+)&tx_list=", packet.message)
            if owner is None:
                return False
            source = int(owner.group(1))
            transfers = [(int(destination), int(amount)) for destination, amount
                         in re.findall(rb"(\d+):(\d+)", packet.message)]
        for destination, amount in transfers:
            self.ledger.append((source, destination, amount))
        return True


class BankClient:
    """A client may request signatures only for an account it controls."""

    def __init__(self, account: int, key: bytes = KEY, *, manual: bool = False):
        self.account, self._key, self._manual = account, key, manual

    def transfer(self, destination: int, amount: int, iv: bytes) -> PacketV1:
        raw = f"from={self.account}&to={destination}&amount={amount}".encode("ascii")
        message = (pkcs7_pad_manual if self._manual else pkcs7_pad)(raw, BLOCK_SIZE)
        tag = (cbc_mac_manual if self._manual else cbc_mac)(message, self._key, iv)
        return PacketV1(message, iv, tag)

    def batch(self, transaction_list: str) -> PacketV2:
        valid = (_transaction_chars_manual(transaction_list) if self._manual
                 else re.fullmatch(r"[0-9:;]+", transaction_list) is not None)
        if not valid:
            raise ValueError("Transaction list contains unsupported characters")
        raw = f"from={self.account}&tx_list={transaction_list}".encode("ascii")
        message = (pkcs7_pad_manual if self._manual else pkcs7_pad)(raw, BLOCK_SIZE)
        tag = (cbc_mac_manual if self._manual else cbc_mac)(message, self._key, ZERO_IV)
        return PacketV2(message, tag)


class CbcMacAttacker:
    @staticmethod
    def replace_first_block(packet: PacketV1, replacement: bytes) -> PacketV1:
        if len(replacement) != BLOCK_SIZE:
            raise ValueError("Replacement must be exactly one block")
        original = packet.message[:BLOCK_SIZE]
        iv = fixed_xor(packet.iv, fixed_xor(original, replacement))
        return PacketV1(replacement + packet.message[BLOCK_SIZE:], iv, packet.tag)

    @staticmethod
    def replace_first_block_manual(packet: PacketV1, replacement: bytes) -> PacketV1:
        if len(replacement) != BLOCK_SIZE:
            raise ValueError("Replacement must be exactly one block")
        iv = bytes(packet.iv[index] ^ packet.message[index] ^ replacement[index]
                   for index in range(BLOCK_SIZE))
        return PacketV1(replacement + packet.message[BLOCK_SIZE:], iv, packet.tag)

    @staticmethod
    def length_extend_manual(victim: PacketV2, controlled: PacketV2) -> PacketV2:
        bridge = bytes(controlled.message[index] ^ victim.tag[index]
                       for index in range(BLOCK_SIZE))
        return PacketV2(
            victim.message + bridge + controlled.message[BLOCK_SIZE:], controlled.tag
        )

    @staticmethod
    def length_extend(victim: PacketV2, controlled: PacketV2) -> PacketV2:
        bridge = fixed_xor(controlled.message[:BLOCK_SIZE], victim.tag)
        return PacketV2(
            victim.message + bridge + controlled.message[BLOCK_SIZE:], controlled.tag
        )


@dataclass(frozen=True)
class ForgeryResult:
    variable_iv_accepted: bool
    length_extension_accepted: bool
    variable_iv_transfer: tuple[int, int, int]
    appended_transfer: tuple[int, int, int]


def _solve(*, manual: bool) -> ForgeryResult:
    server = BankServer(manual=manual)
    attacker = BankClient(ATTACKER, manual=manual)

    # Mallory obtains a valid request from her own account, then changes the
    # equal-length first block and compensates entirely in the transmitted IV.
    own = attacker.transfer(
        ATTACKER, JACKPOT, bytes.fromhex("00112233445566778899aabbccddeeff")
    )
    wanted_first = own.message[:BLOCK_SIZE].replace(b"from=3", b"from=1")
    forge_first = (CbcMacAttacker.replace_first_block_manual if manual
                   else CbcMacAttacker.replace_first_block)
    forged_v1 = forge_first(own, wanted_first)
    variable_ok = server.execute_v1(forged_v1)

    # The controlled message puts the valuable transfer after two complete
    # blocks. Its first block can therefore serve as the algebraic bridge while
    # the visible suffix survives in the forged request.
    victim_client = BankClient(VICTIM, manual=manual)
    victim = victim_client.batch("2:1")
    controlled = attacker.batch("3:0;;;;;;;;;;;;;3:1000000")
    forge_extension = (CbcMacAttacker.length_extend_manual if manual
                       else CbcMacAttacker.length_extend)
    forged_v2 = forge_extension(victim, controlled)
    extension_ok = server.execute_v2(forged_v2)
    return ForgeryResult(variable_ok, extension_ok, server.ledger[0], server.ledger[-1])


def solve() -> ForgeryResult:
    return _solve(manual=False)


def solve_manual() -> ForgeryResult:
    return _solve(manual=True)


def challenge49() -> bool:
    result = solve()
    expected = (VICTIM, ATTACKER, JACKPOT)
    return (
        result == solve_manual()
        and result.variable_iv_accepted
        and result.length_extension_accepted
        and result.variable_iv_transfer == expected
        and result.appended_transfer == expected
    )


def main() -> None:
    result = solve()
    print(f"Variable-IV forgery: {result.variable_iv_transfer}")
    print(f"Fixed-IV length extension: {result.appended_transfer}")


if __name__ == "__main__":
    main()
