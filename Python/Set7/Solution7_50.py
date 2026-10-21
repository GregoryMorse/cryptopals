"""Turn a public-key CBC-MAC into a JavaScript collision."""

from dataclasses import dataclass

from Python.Set1.Solution1_1 import decode_hex_manual
from Python.Set1.Solution1_2 import fixed_xor
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set7.cbc_mac import BLOCK_SIZE, ZERO_IV, cbc_mac, cbc_mac_manual

KEY = b"YELLOW SUBMARINE"
ORIGINAL = b"alert('MZA who was that?');\n"
EXPECTED_TAG = bytes.fromhex("296b8d7cb78a243dda4d0a61d33bbdd1")
PAYLOAD = b"alert('Ayo, the Wu is back!');"


@dataclass(frozen=True)
class Collision:
    original: bytes
    forged: bytes
    tag: bytes
    bridge: bytes


def javascript_mac(source: bytes) -> bytes:
    return cbc_mac(pkcs7_pad(source, BLOCK_SIZE), KEY, ZERO_IV)


def javascript_mac_manual(source: bytes) -> bytes:
    return cbc_mac_manual(pkcs7_pad_manual(source, BLOCK_SIZE), KEY, ZERO_IV)


def _bridge_is_single_line(bridge: bytes) -> bool:
    text = bridge.decode("utf-8", errors="replace")
    return all(character not in "\r\n\u2028\u2029" for character in text)


def _forge(*, manual: bool) -> Collision:
    pad = pkcs7_pad_manual if manual else pkcs7_pad
    mac = cbc_mac_manual if manual else cbc_mac
    javascript_mac_route = javascript_mac_manual if manual else javascript_mac
    expected = (decode_hex_manual("296b8d7cb78a243dda4d0a61d33bbdd1")
                if manual else EXPECTED_TAG)
    original_blocks = pad(ORIGINAL, BLOCK_SIZE)
    if javascript_mac_route(ORIGINAL) != expected:
        raise ValueError("Official CBC-MAC vector does not match")
    for extra_blocks in range(256):
        # The bridge and the remainder of the old program stay inside a line
        # comment.  Vary complete blocks until the bridge has no line break.
        stem = PAYLOAD + b" " * (extra_blocks * BLOCK_SIZE)
        prefix = stem + b" " * ((-len(stem) - 2) % BLOCK_SIZE) + b"//"
        prefix_tag = mac(prefix, KEY, ZERO_IV)
        bridge = (bytes(prefix_tag[index] ^ original_blocks[index]
                        for index in range(BLOCK_SIZE)) if manual
                  else fixed_xor(prefix_tag, original_blocks[:BLOCK_SIZE]))
        if not _bridge_is_single_line(bridge):
            continue
        forged = prefix + bridge + ORIGINAL[BLOCK_SIZE:]
        if javascript_mac_route(forged) == expected:
            return Collision(ORIGINAL, forged, expected, bridge)
    raise RuntimeError("Could not obtain a single-line JavaScript bridge")


def forge() -> Collision:
    return _forge(manual=False)


def forge_manual() -> Collision:
    return _forge(manual=True)


def challenge50() -> bool:
    result = forge()
    return (
        result == forge_manual()
        and result.forged != result.original
        and result.forged.startswith(PAYLOAD)
        and result.forged.endswith(ORIGINAL[BLOCK_SIZE:])
        and javascript_mac(result.forged) == result.tag == EXPECTED_TAG
    )


def main() -> None:
    result = forge()
    print("Forged JavaScript bytes: " + result.forged.hex())
    print("Shared CBC-MAC: " + result.tag.hex())


if __name__ == "__main__":
    main()
