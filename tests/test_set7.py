"""Set 7 constructions, paper vectors, confidence bounds and language parity."""

import importlib
import json
import shutil
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

import pytest

from Python.entropy import FixtureEntropy
from Python.reliability import retry_budget
from Python.Set4.hashes import MD4
from Python.Set7 import Solution7_49 as mac_forgery
from Python.Set7 import Solution7_50 as javascript
from Python.Set7 import Solution7_51 as compression
from Python.Set7 import Solution7_52 as multicollision
from Python.Set7 import Solution7_53 as expandable
from Python.Set7 import Solution7_54 as herding
from Python.Set7 import Solution7_55 as md4_attack
from Python.Set7 import Solution7_56 as rc4_bias
from Python.Set7.cbc_mac import BLOCK_SIZE, ZERO_IV, cbc_mac
from Python.Set7.lzss_manual import compress as lzss_compress
from Python.Set7.lzss_manual import decompress as lzss_decompress
from Python.Set7.toy_hash import (
    ToyHash,
    counter_block,
    counter_block_manual,
    same_state_collision,
    same_state_collision_manual,
)


@pytest.mark.parametrize("number", range(49, 56))
def test_published_challenge(number):
    module = importlib.import_module(f"Python.Set7.Solution7_{number}")
    assert getattr(module, f"challenge{number}")()


def test_cbc_mac_chaining_and_protocol_separation():
    key = mac_forgery.KEY
    first = bytes(range(BLOCK_SIZE))
    second = bytes(range(BLOCK_SIZE, 2 * BLOCK_SIZE))
    tag = cbc_mac(first + second, key)
    assert tag == cbc_mac(second, key, cbc_mac(first, key))
    with pytest.raises(ValueError):
        cbc_mac(b"", key)
    with pytest.raises(ValueError):
        cbc_mac(b"partial", key)


def test_both_bank_forgery_transcripts_are_verified_by_the_server():
    result = mac_forgery.solve()
    expected = (mac_forgery.VICTIM, mac_forgery.ATTACKER, mac_forgery.JACKPOT)
    assert result.variable_iv_accepted and result.length_extension_accepted
    assert result.variable_iv_transfer == result.appended_transfer == expected
    server = mac_forgery.BankServer()
    packet = mac_forgery.BankClient(mac_forgery.ATTACKER).transfer(1, 1, ZERO_IV)
    changed = mac_forgery.PacketV1(packet.message[:-1] + b"x", packet.iv, packet.tag)
    assert not server.execute_v1(changed) and not server.ledger


def test_manual_cbc_mac_bank_routes_and_negative_controls():
    assert mac_forgery.solve_manual() == mac_forgery.solve()
    for key in (mac_forgery.KEY, bytes(range(BLOCK_SIZE))):
        reference_client = mac_forgery.BankClient(mac_forgery.ATTACKER, key)
        manual_client = mac_forgery.BankClient(mac_forgery.ATTACKER, key, manual=True)
        own = reference_client.transfer(mac_forgery.ATTACKER, 1_000_000, ZERO_IV)
        own_manual = manual_client.transfer(mac_forgery.ATTACKER, 1_000_000, ZERO_IV)
        assert own == own_manual
        wanted = own.message[:BLOCK_SIZE].replace(b"from=3", b"from=1")
        forged = mac_forgery.CbcMacAttacker.replace_first_block(own, wanted)
        manual_forged = mac_forgery.CbcMacAttacker.replace_first_block_manual(
            own_manual, wanted
        )
        assert forged == manual_forged
        uncompensated = mac_forgery.PacketV1(forged.message, own.iv, own.tag)
        for manual in (False, True):
            server = mac_forgery.BankServer(key, manual=manual)
            assert not server.execute_v1(uncompensated) and not server.ledger
            assert server.execute_v1(forged)
            assert server.ledger == [(1, 3, 1_000_000)]

        victim = mac_forgery.BankClient(1, key).batch("2:1")
        controlled = reference_client.batch("3:0;;;;;;;;;;;;;3:1000000")
        assert victim == mac_forgery.BankClient(1, key, manual=True).batch("2:1")
        assert controlled == manual_client.batch("3:0;;;;;;;;;;;;;3:1000000")
        extension = mac_forgery.CbcMacAttacker.length_extend(victim, controlled)
        manual_extension = mac_forgery.CbcMacAttacker.length_extend_manual(
            victim, controlled
        )
        assert extension == manual_extension
        no_bridge = mac_forgery.PacketV2(
            victim.message + controlled.message, controlled.tag
        )
        for manual in (False, True):
            server = mac_forgery.BankServer(key, manual=manual)
            assert not server.execute_v2(no_bridge) and not server.ledger
            assert server.execute_v2(extension)
            assert server.ledger[-1] == (1, 3, 1_000_000)
    with pytest.raises(ValueError):
        mac_forgery.BankClient(3, manual=True).batch("3:1&from=1")


def test_javascript_collision_preserves_official_tag_and_visible_payload():
    result = javascript.forge()
    assert result.tag == javascript.EXPECTED_TAG
    assert result.forged.startswith(javascript.PAYLOAD)
    assert result.forged.endswith(javascript.ORIGINAL[BLOCK_SIZE:])
    assert b"//" in result.forged[: -len(javascript.ORIGINAL[BLOCK_SIZE:])]
    assert javascript.javascript_mac(result.original) == javascript.javascript_mac(
        result.forged
    )


def test_challenge50_browser_loader_executes_only_matching_bytes():
    root = Path(__file__).resolve().parents[1]
    source = root / "examples/challenge50/forged.js"
    assert source.read_bytes() == javascript.forge().forged
    assert source.read_bytes() == javascript.forge_manual().forged
    if shutil.which("node") is None:
        pytest.skip("Node.js is needed to exercise the browser demonstration")
    script = r"""
import fs from "node:fs";
import { cbcMac } from "./examples/challenge50/cbc-mac.mjs";
const original = new Uint8Array(fs.readFileSync("./examples/challenge50/forged.js"));
const tag = await cbcMac(original, new TextEncoder().encode("YELLOW SUBMARINE"));
if (Buffer.from(tag).toString("hex") !== "296b8d7cb78a243dda4d0a61d33bbdd1")
  throw Error("published tag mismatch");
const alerts = [];
globalThis.alert = value => alerts.push(value);
let payload = original, inserted = 0;
globalThis.fetch = async () => ({
  ok: true, arrayBuffer: async () => payload.buffer.slice(
    payload.byteOffset, payload.byteOffset + payload.byteLength)
});
const status = { textContent: "" };
globalThis.document = {
  querySelector: () => status, createElement: () => ({ textContent: "" }),
  body: { appendChild: script => { inserted++; eval(script.textContent); } }
};
await import("./examples/challenge50/loader.mjs");
if (inserted !== 1 || alerts.length !== 1 || alerts[0] !== "Ayo, the Wu is back!")
  throw Error("forged program did not execute as intended");
payload = original.slice(); payload[0] ^= 1; inserted = 0;
await import("./examples/challenge50/loader.mjs?tampered");
if (inserted !== 0 || !status.textContent.includes("mismatch"))
  throw Error("loader executed a tampered program");
"""
    subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=root,
        capture_output=True,
        check=True,
    )


def test_compression_oracles_recover_the_same_cookie():
    result = compression.solve()
    assert result.stream == result.cbc == compression.COOKIE
    assert result.stream_queries > 0 and result.cbc_queries > 0
    with pytest.raises(ValueError):
        compression.recover_cookie(compression.CompressionOracle(cbc=False), length=0)


def test_manual_compression_oracle_and_real_encryption_lengths():
    assert compression.ALIGNMENTS == compression.ALIGNMENTS_MANUAL
    for length in (0, 1, 9, 10, 99, 100, 1000):
        payload = b"Q" * length
        assert compression.CompressionOracle(cbc=False, manual=True)._request(
            payload
        ) == compression.CompressionOracle(cbc=False)._request(payload)
    sample = b"sessionid=AbC== sessionid=AbC=="
    assert lzss_compress(sample).hex() == (
        "00730065007300730069006f006e00690064003d004100620043003d003d00200f10"
    )
    for data in (b"", b"a", b"abcabcabc", bytes(range(256)) * 2, b"A" * 1024):
        assert lzss_decompress(lzss_compress(data)) == data
    for manual in (False, True):
        for cbc in (False, True):
            oracle = compression.CompressionOracle(cbc=cbc, manual=manual)
            for payload in (b"", b"sessionid=T", bytes(range(70))):
                observed = oracle.length(payload)
                first = oracle.encrypt_sample(payload, FixtureEntropy(b"first"))
                second = oracle.encrypt_sample(payload, FixtureEntropy(b"second"))
                assert len(first) == len(second) == observed
                assert first != second
                literal = compression.CompressionOracle(
                    cbc=cbc,
                    manual=manual,
                    full_encryption=True,
                    entropy=FixtureEntropy(b"full oracle"),
                )
                assert literal.length(payload) == observed
                assert literal.queries == 1
    for secret in (b"AbC==", b"TWFu"):
        for cbc in (False, True):
            oracle = compression.CompressionOracle(secret, cbc=cbc, manual=True)
            assert (
                compression.recover_cookie_manual(oracle, length=len(secret)) == secret
            )
    assert compression.solve_manual() == compression.solve()


def test_toy_hash_pigeonhole_collision_is_real_and_distinct():
    toy = ToyHash(1)
    left, right, state, calls = same_state_collision(toy, toy.initial, domain=0x7F)
    assert left != right and toy.compress(toy.initial, left) == state
    assert toy.compress(toy.initial, right) == state and calls <= 257
    assert (left, right, state, calls) == same_state_collision_manual(
        toy, toy.initial, domain=0x7F
    )
    for value in (0, 1, 255, 256, (1 << 120) - 1):
        assert counter_block_manual(value, domain=23) == counter_block(value, domain=23)
    for size in (1, 2):
        candidate = ToyHash(size)
        for length in (0, 1, 15, 16, 17, 144):
            message = bytes(range(length))
            assert candidate.padding_manual(length) == candidate.padding(length)
            assert candidate.digest_manual(message) == candidate.digest(message)


def test_multicollision_second_preimage_and_herding_are_fully_verified():
    multi = multicollision.solve()
    assert multi == multicollision.solve_manual()
    assert multi.count == 512 and multi.levels == 9
    assert multi.compression_calls == 231
    f, g = ToyHash(1), ToyHash(2)
    assert multi.count == 1 << multi.levels
    assert f.digest(multi.combined_left) == f.digest(multi.combined_right)
    assert g.digest(multi.combined_left) == g.digest(multi.combined_right)

    second = expandable.solve()
    assert second.original != second.forged
    assert len(second.original) == len(second.forged)
    assert ToyHash(2).digest(second.original) == ToyHash(2).digest(second.forged)

    prediction = herding.solve()
    assert len(prediction.revealed) == prediction.total_blocks * BLOCK_SIZE
    assert ToyHash(2).digest(prediction.revealed) == prediction.commitment


def test_expandable_manual_route_and_all_lengths():
    reference = expandable.solve()
    assert reference == expandable.solve_manual()
    assert reference.bridge_index == 78
    assert reference.expandable_blocks == 77
    assert reference.compression_calls == 5749
    assert reference.digest == bytes.fromhex("9304")
    toy = ToyHash(2)
    for levels in (2, 3, 8):
        stages, state, calls = expandable.build_expandable(toy, levels)
        manual_stages, manual_state, manual_calls = expandable.build_expandable(
            toy, levels, manual=True
        )
        assert (stages, state, calls) == (manual_stages, manual_state, manual_calls)
        for block_count in range(levels, levels + (1 << levels)):
            message = expandable.expand_to(stages, block_count, manual=True)
            assert len(message) == block_count * BLOCK_SIZE
            assert toy.state_manual(message) == state
            assert message == expandable.expand_to(stages, block_count)


def test_herding_manual_diamond_and_commitment():
    reference = herding.solve()
    assert reference == herding.solve_manual()
    assert reference.commitment == bytes.fromhex("450c")
    assert reference.leaf == bytes.fromhex("006d")
    assert reference.compression_calls == 182588
    assert reference.total_blocks == 41
    toy = ToyHash(2)
    for depth in (2, 3, 8):
        diamond = herding.build_diamond(toy, depth)
        manual = herding.build_diamond_manual(toy, depth)
        assert diamond.leaves == manual.leaves
        assert diamond.root == manual.root
        assert diamond.compression_calls == manual.compression_calls
        for leaf in manual.leaves:
            state = leaf
            for edges in manual.levels:
                edge = edges[int.from_bytes(state, "big")]
                assert edge is not None
                block, parent = edge
                assert toy.compress_manual(state, block) == parent
                state = parent
            assert state == manual.root
    assert toy.digest_manual(reference.revealed) == reference.commitment


def test_wang_and_naito_vectors_and_generated_collision_verify_independently():
    result = md4_attack.solve()
    assert result == md4_attack.solve_manual()
    generated = result.generated
    assert generated.attempts == 1
    assert generated.digest.hex() == "587fad7fef9443fccb7f2e578b3d5fbe"
    assert generated.left != generated.right
    assert md4_attack.apply_wang_differential(generated.left) == generated.right
    assert md4_attack.apply_wang_differential_manual(generated.left) == generated.right
    assert MD4.digest(generated.left) == MD4.digest(generated.right) == generated.digest
    assert md4_attack.md4_digest_manual(generated.left) == generated.digest
    assert md4_attack.md4_digest_manual(generated.right) == generated.digest
    assert result.wang_vector_digest.hex() == "4d7e6a1defa93d2dde05b45d864c429b"
    assert result.naito_vector_digest.hex() == "defb44f0bfd55db407cd074eb10d633a"
    assert result.wang_compression_state == md4_attack.WANG_COMPRESSION_STATE
    assert result.naito_compression_state == md4_attack.NAITO_COMPRESSION_STATE


@pytest.mark.parametrize("length", (0, 1, 55, 56, 63, 64, 119, 120))
def test_md4_padding_and_digest_block_boundaries(length):
    from Python.Set4.hashes import md4_digest_manual
    from Python.Set7.md4_collision import MD4 as WangMD4

    source = bytes(index & 255 for index in range(length))
    padded = WangMD4.pad(source, priorBlocks=2)
    zeros = (55 - length % 64) % 64
    assert len(padded) % 64 == 0
    assert padded == source + b"\x80" + bytes(zeros) + ((length + 128) * 8).to_bytes(8, "little")
    assert WangMD4().computeHash(source) == MD4.digest(source) == md4_digest_manual(source)


def test_md4_source_block_word_encoding_routes():
    from Python.Set7.md4_collision import (
        decode_block_words,
        decode_block_words_manual,
        encode_block_words,
        encode_block_words_manual,
    )

    blocks = [
        bytes(64),
        bytes(range(64)),
        bytes([255]) * 64,
        bytes([0x80, 0, 0, 0] * 16),
        bytes([0, 0, 0, 0x80] * 16),
    ]
    for block in blocks:
        manual = decode_block_words_manual(block)
        assert manual == decode_block_words(block)
        assert encode_block_words_manual(manual) == block
        assert encode_block_words(manual) == block
    mixed = bytes([0x12, 0x34, 0x56, 0x78] + [0] * 60)
    assert decode_block_words_manual(mixed)[0] == 0x78563412
    for malformed in (b"", bytes(63), bytes(65)):
        with pytest.raises(ValueError):
            decode_block_words_manual(malformed)
        with pytest.raises(ValueError):
            decode_block_words(malformed)


def test_md4_certified_zero_source_completion():
    from Python.Set7.md4_collision import generate_collision

    result = generate_collision(max_attempts=0, manual_digest=True)
    assert result.attempts == 1
    assert result.left.hex() == (
        "f87ffaff4000e40ffcffff8fc03f88ff10fc1b00b8a9ffff06f57fbfffff7fbb"
        "0084510060e7fb3f8ccfab482bf0fff37b9c5f0b3bc4845c8088fbff3cee7f00"
    )
    assert result.left != result.right


def test_md4_naito_fallback_selects_first_passing_trial():
    from Python.Set4.hashes import md4_digest_manual
    from Python.Set7.md4_collision import MD4, apply_wang_differential_manual
    from Python.Set7.md4_first_round_repair import naito_incremental_b3_candidate
    from Python.Set7.md4_path_conditions import has_implemented_path, path_steps

    # One input-bit change to the paper's random block enters the 19-bit loop.
    source = bytearray(md4_attack._paper_words(md4_attack.NAITO_RANDOM_WORDS))
    early_observed = []
    assert MD4.wangsAttack(bytes(source), True, True,
                           stage_observer=lambda stage, block: early_observed.append((stage, block))) == (
        md4_attack.solve().generated.left
    )
    assert [stage for stage, _ in early_observed
            if not stage.startswith(("c5_", "b5_"))] == [
        "first_round", "after_a5", "before_c5", "after_c5",
        "after_b5", "after_a6", "after_d6", "after_c6",
    ]
    source[0] ^= 1
    first_round = bytes.fromhex(
        "369dce2460fc4d5ec38fb8335cbe989c3d63ee92b0accda2ca9af3885f92361fc"
        "8be8a0e5957e70b0633ab06ab73a181af25619e6364606182768930a5086a00"
    )
    after_a5 = bytes.fromhex(
        "369d8b3460fc2d60c38fb8b55cbe901c3d630615b0accda2ca9af3885f92361fc"
        "8be8a0e5957e70b0633ab06ab73a181af25619e6364606182768930a5086a00"
    )
    before_c5 = bytes.fromhex(
        "369d8b34a0fc2d60c38fb8b55cbe901c3d43a615b08ccd9dca9af3845f92361bc"
        "8be8a095957e70b0633ab06ab73a181af25619e6364606182768930a5086a00"
    )
    after_c5 = bytes.fromhex(
        "369d8b34a0fc2d60c38fb8b55cbe901c3d43a615b090cd9dca9af3845f92361bc"
        "8be88095957e50b0633ab06ab73a181af25619e63646061827a8930a5086a00"
    )
    after_b5 = bytes.fromhex(
        "369d8b34a0fc2d60c38fb8b55cbe901c3d43a615b090cd9dca9af3845f92361bc"
        "8be88095957e50b9633ab06ab73a1a1afa55b9e6364606182fa8430a5086900"
    )
    after_a6 = bytes.fromhex(
        "369d8b34a0fc2d6ec38fb8b55ebe901c3d43a615a990cd9dca9af3845f92361bc"
        "8be88095957e50b9633ab06ab73a1a1afa55b9e6364606182fa8430a5086900"
    )
    after_d6 = bytes.fromhex(
        "369d8b34a0fc2d6ec38fb8b55ebe901c3d43a615a9904d9eca9af3445f92361bc"
        "8be88095957e5cb9633ab06ab73a1a1afa55b9e6364606182fa8430a5086900"
    )
    prepared = bytes.fromhex(
        "369d8b34a0fc2d6ec38fb8b55ebe901c3d43a615a9904d9eca9af3445f92361bc"
        "8be88095957f5cb9633ab06ab73a1a1afa55b9e6364605982fa8430a5086900"
    )
    expected = bytes.fromhex(
        "369d8b34a0fc2d6ec38fb8b55ebe901c3d43a615a9904d9eca9af3445f92361bc"
        "8be88095957f5cb9633ab06db7ba1a1afa55b9e6364605982fa8430a508e9be"
    )
    observed_prepared = []
    assert MD4.wangsAttack(bytes(source), True, True,
                           stage_observer=lambda stage, block: observed_prepared.append((stage, block))) == expected
    assert [(stage, block) for stage, block in observed_prepared
            if not stage.startswith(("c5_", "b5_"))] == [
        ("first_round", first_round),
        ("after_a5", after_a5),
        ("before_c5", before_c5),
        ("after_c5", after_c5),
        ("after_b5", after_b5),
        ("after_a6", after_a6),
        ("after_d6", after_d6),
        ("after_c6", prepared),
        ("fallback", prepared),
    ]
    free_input_bits = (4, 5, 11, 13, 14, 15, 16, 17, 18, 19, 20, 21,
                       22, 23, 24, 25, 26, 27, 30)
    assert not all((path_steps(prepared)[step] >> 31) & 1 for step in (35, 36))
    for index in range(1, 8):
        mask = sum(1 << ((19 + bit) % 32) for position, bit in
                   enumerate(free_input_bits) if index & (1 << position))
        candidate = naito_incremental_b3_candidate(prepared, mask)
        steps = path_steps(candidate)
        assert all((steps[step] >> 31) & 1 for step in (35, 36)) == (index == 7)
        if index == 7:
            assert candidate == expected
    assert has_implemented_path(expected)
    partner = apply_wang_differential_manual(expected)
    assert expected != partner
    assert md4_digest_manual(expected) == md4_digest_manual(partner)


def test_md4_a3_and_d3_targets_replay_the_source_bit_conditions():
    from Python.Set7.md4_collision import a3_target, d3_target

    a3_required = sum(1 << bit for bit in (12, 13, 14, 21))
    a3_cleared = sum(1 << bit for bit in (16, 18, 19, 20))
    a3_aligned = (1 << 22) | (1 << 25)
    for raw in (0, 0xFFFFFFFF, 0x13579BDF):
        for b2 in (0, 0xFFFFFFFF, 0x2468ACE0):
            target = a3_target(raw, b2)
            assert target & a3_required == a3_required
            assert target & a3_cleared == 0
            assert target & a3_aligned == b2 & a3_aligned

    required = sum(1 << bit for bit in (12, 13, 14, 20, 21, 25))
    cleared = sum(1 << bit for bit in (16, 19, 22))
    aligned = sum(1 << bit for bit in (15, 18, 29))
    for raw in (0, 0xFFFFFFFF, 0x13579BDF):
        for a3 in (0, 0xFFFFFFFF, 0x2468ACE0):
            target = d3_target(raw, a3, multi=True)
            assert target & required == required
            assert target & cleared == 0
            assert target & aligned == a3 & aligned
            assert d3_target(raw, a3, multi=False) & (aligned ^ (1 << 29)) == (
                raw & (aligned ^ (1 << 29))
            )


def test_md4_c3_b3_a4_targets_replay_naito_shield():
    from Python.Set7.md4_collision import (
        NAITO_SHIELD_MASK,
        a4_target,
        b3_target,
        c3_target,
    )

    assert NAITO_SHIELD_MASK == 0x41827FFF
    for raw in (0, 0xFFFFFFFF, 0x13579BDF):
        for reference in (0, 0xFFFFFFFF, 0x2468ACE0):
            c3 = c3_target(raw, reference, multi=True, naito=True)
            assert c3 & ((1 << 16) | (1 << 29)) == (1 << 16) | (1 << 29)
            assert c3 & sum(1 << bit for bit in (15, 18, 19, 20, 21, 22, 25)) == 0
            assert c3 & ((1 << 31) | NAITO_SHIELD_MASK) == (
                reference & ((1 << 31) | NAITO_SHIELD_MASK)
            )

            b3 = b3_target(raw, reference, multi=True)
            required = sum(1 << bit for bit in (15, 18, 20, 21, 25, 26, 27))
            assert b3 & required == required
            assert b3 & sum(1 << bit for bit in (16, 19, 29, 31)) == 0
            assert b3 & (1 << 22) == reference & (1 << 22)

            a4 = a4_target(raw, reference, multi=True, naito=True)
            assert a4 & ((1 << 15) | (1 << 18) | (1 << 29)) == (
                (1 << 15) | (1 << 18) | (1 << 29)
            )
            assert a4 & ((1 << 16) | (1 << 22) | (1 << 25) | (1 << 31)) == 0
            assert a4 & NAITO_SHIELD_MASK == 0
            assert a4 & ((1 << 26) | (1 << 28)) == reference & ((1 << 26) | (1 << 28))


def test_md4_full_path_replayed_from_manual_steps():
    from Python.Set7.md4_path_conditions import (
        CONDITIONS,
        has_implemented_path,
        path_steps,
    )

    generated = md4_attack.solve().generated.left
    assert len(CONDITIONS) == 126
    assert len(path_steps(generated)) == 48
    assert has_implemented_path(generated)
    assert has_implemented_path(md4_attack._paper_words(md4_attack.NAITO_LEFT_WORDS))
    corrupted = bytearray(generated)
    corrupted[0] ^= 1
    assert not has_implemented_path(bytes(corrupted))
    with pytest.raises(ValueError):
        path_steps(bytes(63))


def test_generic_md4_word_repair_rejoins_the_first_round():
    from Python.Set7.md4_first_round_repair import repair_after_word
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    expected_start_zero = (
        "369d4f2450fc4d6ed38fb83756be8fa035637697aa3c4a9ec8a273c85f92b6c"
        "4c8ca120ad9d8e64b9b6d2b05ec63a11161a95ce2af24642e02fc86301c176a80"
    )
    for block in (generated, md4_attack._paper_words(md4_attack.NAITO_LEFT_WORDS)):
        original_steps = path_steps(block)
        for start in (0, 4, 8, 11):
            new_word = int.from_bytes(block[4 * start : 4 * start + 4], "little") ^ 1
            repaired = repair_after_word(block, start, new_word)
            replay = path_steps(repaired)
            assert repaired[4 * start : 4 * start + 4] == new_word.to_bytes(4, "little")
            assert (
                replay[start + 1 : start + 5] == original_steps[start + 1 : start + 5]
            )
            assert replay[start + 5 : 16] == original_steps[start + 5 : 16]
            assert repaired[4 * (start + 5) :] == block[4 * (start + 5) :]
            if block == generated and start == 0:
                assert repaired.hex() == expected_start_zero
    with pytest.raises(ValueError):
        repair_after_word(bytes(63), 0, 0)
    with pytest.raises(ValueError):
        repair_after_word(bytes(64), 12, 0)
    with pytest.raises(ValueError):
        repair_after_word(bytes(64), 0, 1 << 32)


def test_md4_exact_a5_forcing_preserves_first_round():
    from Python.Set7.md4_first_round_repair import force_a5
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    baseline = path_steps(generated)
    desired = baseline[16] ^ 0x80000000
    forced = force_a5(generated, desired)
    replay = path_steps(forced)
    assert replay[16] == desired
    assert replay[5:16] == baseline[5:16]
    assert forced.hex() == (
        "379d4f1461fc4d6ecb8fb8b75fbe8f202e637617aa3c4a9ec8a273c85f92b6c"
        "4c8ca120ad9d8e64b9b6d2b05ec63a11161a95ce2af24642e02fc86301c176a80"
    )
    with pytest.raises(ValueError):
        force_a5(generated, 1 << 32)


def test_md4_first_three_second_round_outputs_forced_exactly():
    from Python.Set7.md4_first_round_repair import (
        first_three_second_round_outputs,
        force_c5,
        force_d5,
        force_first_three,
        force_second_round_step,
    )
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    baseline = path_steps(generated)
    targets = tuple(baseline[16 + i] ^ (1 << (31 - i)) for i in range(3))
    d5_only = path_steps(force_d5(generated, targets[1]))
    c5_only = path_steps(force_c5(generated, targets[2]))
    assert d5_only[16:18] == (baseline[16], targets[1])
    assert c5_only[16:19] == (baseline[16], baseline[17], targets[2])
    forced = force_first_three(generated, *targets)
    replay = path_steps(forced)
    assert tuple(replay[16:19]) == targets
    assert first_three_second_round_outputs(forced) == targets
    assert replay[12:16] == baseline[12:16]
    assert forced.hex() == (
        "379d4f1461fc4d6ecb8fb8b75fbe8f202d637695a23c4a8ee4a273d86392b6b"
        "4c8ca224afcd8e64abb6dab88f363a10f88a9dc61af24642e02fc86301c176a80"
    )
    with pytest.raises(ValueError):
        force_second_round_step(generated, 3, 0)


def test_md4_a6_skipped_m4_repair_rejoins_and_targets_exactly():
    from Python.Set7.md4_first_round_repair import (
        force_a6,
        naito_a6_bit_correction,
        repair_m1_for_a6,
        round_two_a6,
    )
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    valid = invalid = 0
    for block in (
        generated,
        md4_attack._paper_words(md4_attack.NAITO_LEFT_WORDS),
        bytes(64),
        bytes(range(64)),
    ):
        baseline = path_steps(block)
        assert round_two_a6(block) == baseline[20]
        m1 = int.from_bytes(block[4:8], "little")
        for bit in range(32):
            try:
                candidate = repair_m1_for_a6(block, m1 ^ (1 << bit))
            except ValueError:
                invalid += 1
                continue
            valid += 1
            replay = path_steps(candidate)
            assert replay[2:20] == baseline[2:20]
            assert candidate[16:20] == block[16:20]
            assert candidate[24:] == block[24:]
            assert round_two_a6(candidate) == replay[20]
            assert force_a6(block, replay[20]) == candidate
            if block == generated and bit == 1:
                assert candidate.hex() == (
                    "379d4f2462fc4d6ecb8fb8375ebd8fa02d637697aa3b4a9ec8a273c85f92b6c"
                    "4c8ca120ad9d8e64b9b6d2b05ec63a11161a95ce2af24642e02fc86301c176a80"
                )
        for output_bit in (28, 29, 31):
            d1_bit = (output_bit + 4) % 32
            if not baseline[3] & (1 << d1_bit):
                with pytest.raises(ValueError, match="b1 bit condition"):
                    naito_a6_bit_correction(block, output_bit)
                continue
            corrected = naito_a6_bit_correction(block, output_bit)
            replay = path_steps(corrected)
            assert replay[1] ^ baseline[1] == 1 << d1_bit
            assert replay[2:20] == baseline[2:20]
            assert round_two_a6(corrected) == replay[20]
            if block == generated and output_bit == 29:
                assert corrected.hex() == (
                    "379d4f2460fc4d72cb8fb8375cbe8fa02d637697a83c4a9ec8a273c85f92b6c"
                    "4c8ca120ad9d8e64b9b6d2b05ec63a11161a95ce2af24642e02fc86301c176a80"
                )
    assert valid > 0 and invalid > 0
    with pytest.raises(ValueError, match="skipped output"):
        repair_m1_for_a6(generated, int.from_bytes(generated[4:8], "little") ^ 1)
    with pytest.raises(ValueError):
        force_a6(generated, 1 << 32)
    with pytest.raises(ValueError):
        naito_a6_bit_correction(generated, 30)


def test_md4_d6_skipped_m8_repair_rejoins_and_targets_exactly():
    from Python.Set7.md4_first_round_repair import (
        force_d6,
        naito_d6_bit_correction,
        repair_m5_for_d6,
        round_two_d6,
    )
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    valid = invalid = signed = 0
    for block in (generated, bytes(64), bytes(range(64))):
        baseline = path_steps(block)
        assert round_two_d6(block) == baseline[21]
        m5 = int.from_bytes(block[20:24], "little")
        for bit in range(32):
            try:
                candidate = repair_m5_for_d6(block, m5 ^ (1 << bit))
            except ValueError:
                invalid += 1
                continue
            valid += 1
            replay = path_steps(candidate)
            assert replay[6:21] == baseline[6:21]
            assert all(
                candidate[4 * index : 4 * index + 4] == block[4 * index : 4 * index + 4]
                for index in range(16)
                if index not in (5, 6, 7, 9)
            )
            assert round_two_d6(candidate) == replay[21]
            assert force_d6(block, replay[21]) == candidate
        if baseline[7] & (1 << 30):
            signed += 1
            candidate = naito_d6_bit_correction(block)
            replay = path_steps(candidate)
            assert replay[5] ^ baseline[5] == 1 << 30
            assert replay[6:21] == baseline[6:21]
            assert round_two_d6(candidate) == replay[21]
        else:
            with pytest.raises(ValueError, match="b2 bit condition"):
                naito_d6_bit_correction(block)
    assert valid > 0 and invalid > 0 and signed > 0
    with pytest.raises(ValueError):
        force_d6(generated, 1 << 32)


def test_md4_c6_skipped_m12_repair_rejoins_and_targets_exactly():
    from Python.Set7.md4_first_round_repair import (
        force_c6,
        naito_c6_bit_correction,
        repair_m9_for_c6,
        round_two_c6,
    )
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    valid = invalid = signed = 0
    for block in (generated, bytes(64), bytes(range(64))):
        baseline = path_steps(block)
        assert round_two_c6(block) == baseline[22]
        m9 = int.from_bytes(block[36:40], "little")
        for bit in range(32):
            try:
                candidate = repair_m9_for_c6(block, m9 ^ (1 << bit))
            except ValueError:
                invalid += 1
                continue
            valid += 1
            replay = path_steps(candidate)
            assert replay[10:22] == baseline[10:22]
            assert all(
                candidate[4 * index : 4 * index + 4] == block[4 * index : 4 * index + 4]
                for index in range(16)
                if index not in (9, 10, 11, 13)
            )
            assert round_two_c6(candidate) == replay[22]
            assert force_c6(block, replay[22]) == candidate
        for output_bit in (28, 29):
            d3_bit = output_bit - 2
            if not baseline[11] & (1 << d3_bit):
                with pytest.raises(ValueError, match="b3 bit condition"):
                    naito_c6_bit_correction(block, output_bit)
                continue
            signed += 1
            candidate = naito_c6_bit_correction(block, output_bit)
            replay = path_steps(candidate)
            assert replay[9] ^ baseline[9] == 1 << d3_bit
            assert replay[10:22] == baseline[10:22]
            assert round_two_c6(candidate) == replay[22]
    assert valid > 0 and invalid > 0 and signed > 0
    with pytest.raises(ValueError):
        force_c6(generated, 1 << 32)
    with pytest.raises(ValueError):
        naito_c6_bit_correction(generated, 31)


def test_md4_c6_bit32_internal_collision_rejoins_round_one():
    from Python.Set7.md4_first_round_repair import (
        naito_c6_bit32_correction,
        repair_after_word,
    )
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    m6 = int.from_bytes(generated[24:28], "little")
    prepared = repair_after_word(generated, 6, (m6 - (1 << 11)) & 0xFFFFFFFF)
    before = path_steps(prepared)
    assert all(before[index] & (1 << 22) == 0 for index in (6, 7, 8))
    assert before[4] & (1 << 22) == before[5] & (1 << 22)
    assert before[21] & (1 << 31) == before[22] & (1 << 31)
    corrected = naito_c6_bit32_correction(prepared)
    after = path_steps(corrected)
    assert corrected == generated
    assert after[6] ^ before[6] == 1 << 22
    assert after[7:22] == before[7:22]
    assert after[22] & (1 << 31) != after[21] & (1 << 31)
    with pytest.raises(ValueError, match="protection conditions"):
        naito_c6_bit32_correction(generated)


def test_md4_c5_bit32_table3_carry_correction():
    from Python.Set7.md4_first_round_repair import (
        naito_c5_bit32_correction,
        repair_after_word,
    )
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    prepared = bytearray(generated)
    m14 = int.from_bytes(prepared[56:60], "little")
    prepared[56:60] = ((m14 - (1 << 10)) & 0xFFFFFFFF).to_bytes(4, "little")
    prepared = bytes(prepared)
    before = path_steps(prepared)
    assert before[14] & (1 << 21) == 0
    assert before[13] & (1 << 21) == before[12] & (1 << 21)
    assert before[15] & (1 << 21) == before[13] & (1 << 21)
    assert before[16] & (1 << 21) == before[15] & (1 << 21)
    assert before[18] & (1 << 30)
    assert before[18] & (1 << 31) != before[17] & (1 << 31)
    corrected = naito_c5_bit32_correction(prepared)
    after = path_steps(corrected)
    assert corrected == generated
    assert after[14] ^ before[14] == 1 << 21
    assert after[15:18] == before[15:18]
    assert after[18] & (1 << 31) == after[17] & (1 << 31)
    assert before[18] == 0xDEB9A78E
    assert after[18] == 0x1EB9A78F
    assert (after[18] - before[18]) & 0xFFFFFFFF == 0x40000001
    m8 = int.from_bytes(prepared[32:36], "little")
    no_carry = repair_after_word(prepared, 8, m8 ^ (1 << 20))
    assert path_steps(no_carry)[18] & (1 << 30) == 0
    with pytest.raises(ValueError, match="carry guard"):
        naito_c5_bit32_correction(no_carry)
    with pytest.raises(ValueError, match="c4 bit-21 zero guard"):
        naito_c5_bit32_correction(generated)


def test_md4_c5_bit29_guarded_m14_correction():
    import random

    from Python.Set7.md4_first_round_repair import naito_c5_bit29_correction
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    prepared = bytearray(generated)
    m14 = int.from_bytes(prepared[56:60], "little")
    prepared[56:60] = ((m14 - (1 << 8)) & 0xFFFFFFFF).to_bytes(4, "little")
    prepared = bytes(prepared)
    before = path_steps(prepared)
    after_block = naito_c5_bit29_correction(prepared)
    after = path_steps(after_block)
    assert after_block == generated
    assert after[14] ^ before[14] == 1 << 19
    assert after[15:18] == before[15:18]
    assert (after[18] ^ before[18]) & (1 << 28)
    assert (after[18] ^ after[17]) & (1 << 28) == 0
    with pytest.raises(ValueError, match="c4 bit-19 zero guard"):
        naito_c5_bit29_correction(generated)
    unguarded = bytearray(generated)
    unguarded[56:60] = ((m14 + (1 << 8)) & 0xFFFFFFFF).to_bytes(4, "little")
    unguarded_steps = path_steps(bytes(unguarded))
    generated_steps = path_steps(generated)
    assert all(
        unguarded_steps[index] != generated_steps[index] for index in (15, 16, 17)
    )

    rng = random.Random(0xC529)
    accepted = 0
    for _ in range(512):
        block = rng.randbytes(64)
        try:
            repaired = naito_c5_bit29_correction(block)
        except ValueError:
            continue
        old = path_steps(block)
        new = path_steps(repaired)
        assert new[:14] == old[:14]
        assert new[14] ^ old[14] == 1 << 19
        assert new[15:18] == old[15:18]
        assert (new[18] ^ old[18]) & (1 << 28)
        assert (new[18] ^ new[17]) & (1 << 28) == 0
        accepted += 1
    assert accepted >= 4


def test_md4_c5_signed_m8_four_word_correction():
    import random

    from Python.Set7.md4_first_round_repair import (
        correct_c5_bit_with_m8,
        repair_after_word,
    )
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    generated_steps = path_steps(generated)
    m8 = int.from_bytes(generated[32:36], "little")
    delta = 1 << 20
    changed_m8 = (
        m8 + delta if not generated_steps[8] & (1 << 23) else m8 - delta
    ) & 0xFFFFFFFF
    prepared = repair_after_word(generated, 8, changed_m8)
    assert prepared.hex() == (
        "379d4f2460fc4d6ecb8fb8375ebe8fa02d637697aa3c4a9ec8a273c85f92b6c"
        "4c8ca020ad9d8e64b9b6dab05ec63a11161a9dce2af24642e02fc86301c176a80"
    )
    assert correct_c5_bit_with_m8(prepared, 29) == generated
    corrected30 = correct_c5_bit_with_m8(generated, 30)
    assert corrected30.hex() == (
        "379d4f2460fc4d6ecb8fb8375ebe8fa02d637697aa3c4a9ec8a273c85f92b6c"
        "4c8caf209d9d8e64c9b6d2b06ec63a11161a95ce3af24642e02fc86301c176a80"
    )
    with pytest.raises(ValueError, match="only c5 bits"):
        correct_c5_bit_with_m8(generated, 28)
    with pytest.raises(ValueError, match="already holds"):
        correct_c5_bit_with_m8(generated, 29)

    rng = random.Random(0xC58)
    for output_bit in (29, 30):
        accepted = 0
        for _ in range(128):
            block = rng.randbytes(64)
            try:
                corrected = correct_c5_bit_with_m8(block, output_bit)
            except ValueError:
                continue
            before = path_steps(block)
            after = path_steps(corrected)
            assert after[:8] == before[:8]
            assert after[8] ^ before[8] == 1 << (output_bit - 6)
            assert after[9:18] == before[9:18]
            assert (after[18] ^ before[18]) & (1 << output_bit)
            if output_bit == 29:
                assert (after[18] ^ after[17]) & (1 << 29) == 0
            else:
                assert after[18] & (1 << 30)
            accepted += 1
        assert accepted >= 32


def test_md4_d5_signed_m1_m4_m5_correction():
    import random

    from Python.Set7.md4_first_round_repair import correct_d5_bit18_with_m1
    from Python.Set7.md4_path_conditions import path_steps

    fixtures = (
        (
            0,
            "f94c2bbe011e82061a551474b15ddbc908579149dc69c43040bd819e6983d0e1"
            "87e9f007a2938e2d42c849ccec316b07b0390f8342976e897f6269bf7ed521e9",
            "f94c2bbe411e82061a551474b15ddbc908379149dc49c43040bd819e6983d0e1"
            "87e9f007a2938e2d42c849ccec316b07b0390f8342976e897f6269bf7ed521e9",
        ),
        (
            1,
            "1b8476c851b6f15c5632448c46a6ab9f1badbf34f259a64800dfe2d1c31dab6d"
            "451a605d2269dba2f4212418c8bc7c6fdceb76fcbd278cd8309487a5c5873b85",
            "1b8476c811b6f15c5632448c46a6ab9f1bcdbf34f279a64800dfe2d1c31dab6d"
            "451a605d2269dba2f4212418c8bc7c6fdceb76fcbd278cd8309487a5c5873b85",
        ),
    )
    for old_bit, source_hex, expected_hex in fixtures:
        source = bytes.fromhex(source_hex)
        corrected = correct_d5_bit18_with_m1(source)
        assert corrected.hex() == expected_hex
        before, after = path_steps(source), path_steps(corrected)
        assert bool(before[1] & (1 << 13)) == bool(old_bit)
        assert after[1] ^ before[1] == 1 << 13
        assert after[0] == before[0]
        assert after[2:17] == before[2:17]
        assert (after[17] ^ before[17]) & (1 << 18)
        assert (after[17] ^ after[16]) & (1 << 18) == 0
        with pytest.raises(ValueError, match="already holds"):
            correct_d5_bit18_with_m1(corrected)

    rng = random.Random(0xD519)
    seen = {0: 0, 1: 0}
    for _ in range(512):
        block = rng.randbytes(64)
        try:
            corrected = correct_d5_bit18_with_m1(block)
        except ValueError:
            continue
        before, after = path_steps(block), path_steps(corrected)
        seen[bool(before[1] & (1 << 13))] += 1
        assert after[1] ^ before[1] == 1 << 13
        assert after[0] == before[0]
        assert after[2:17] == before[2:17]
        assert (after[17] ^ after[16]) & (1 << 18) == 0
    assert all(count >= 4 for count in seen.values())


def test_md4_c5_guarded_m5_m8_m9_correction():
    import random

    from Python.Set7.md4_first_round_repair import correct_c5_bit_with_m5
    from Python.Set7.md4_path_conditions import path_steps

    fixtures = (
        (
            25,
            "ef12cfda5178392733b97d7336e472ec8512ceb21048bcd0819dc6dcd783e85b"
            "02f757a5e4128484c49cbf09e115208f726eeab239e939ea7eb14a5ef0381c40",
            "ef12cfda5178392733b97d7336e472ec8512ceb2104abcd0819dc6dcd783e85b"
            "02f756a5e4128384c49cbf09e115208f726eeab239e939ea7eb14a5ef0381c40",
        ),
        (
            26,
            "fbf13a816ac7e8ec326fb4fae95992e6c2eed0a2da9e2eab715de83d6643bb8d"
            "8806b221ce4e365f017a9a1be47c96a93c519b316d4cebd39f3183f783cdbaea",
            "fbf13a816ac7e8ec326fb4fae95992e6c2eed0a2daa22eab715de83d6643bb8d"
            "8806b021ce4e345f017a9a1be47c96a93c519b316d4cebd39f3183f783cdbaea",
        ),
        (
            25,
            "eb34cd89af4524780fc1299ecdb9b970cb7cc65960f6778f9e750e3355ef9156"
            "f561e1ee73b538b0c8e36c554a88887376fb2439dee6c5344ed13481155da77c",
            "eb34cd89af4524780fc1299ecdb9b970cb7cc65960f8778f9e750f3355ef9156"
            "f561e0ee73b537b0c8e36c554a88887376fb2439dee6c5344ed13481155da77c",
        ),
        (
            26,
            "b551177dec2a08d5422de2122b45a58ca2f422e90387b7a8d084635e2edeae18"
            "6f9a10551beb93f743291a54d7910a040737b1b3ec45395321862f6522602de5",
            "b551177dec2a08d5422de2122b45a58ca2f422e9038bb7a8d084655e2edeae18"
            "6f9a0e551beb91f743291a54d7910a040737b1b3ec45395321862f6522602de5",
        ),
    )
    for fixture_index, (output_bit, source_hex, expected_hex) in enumerate(fixtures):
        source = bytes.fromhex(source_hex)
        corrected = correct_c5_bit_with_m5(source, output_bit)
        assert corrected.hex() == expected_hex
        before, after = path_steps(source), path_steps(corrected)
        if fixture_index >= 2:
            bit = 1 << (output_bit - 9)
            assert (before[4] & bit) != (before[3] & bit)
            assert corrected[24:28] != source[24:28]
        assert after[:5] == before[:5]
        assert after[5] ^ before[5] == 1 << (output_bit - 9)
        assert after[6:18] == before[6:18]
        assert (after[18] ^ before[18]) & (1 << output_bit)
        assert (after[18] ^ after[17]) & (1 << output_bit) == 0
        with pytest.raises(ValueError, match="d2 zero guard"):
            correct_c5_bit_with_m5(corrected, output_bit)

    with pytest.raises(ValueError, match="only c5 bits"):
        correct_c5_bit_with_m5(bytes(64), 27)
    with pytest.raises(ValueError, match="already holds"):
        correct_c5_bit_with_m5(md4_attack.solve().generated.left, 25)

    rng = random.Random(0xC525)
    for output_bit in (25, 26):
        accepted = 0
        for _ in range(512):
            block = rng.randbytes(64)
            try:
                corrected = correct_c5_bit_with_m5(block, output_bit)
            except ValueError:
                continue
            before, after = path_steps(block), path_steps(corrected)
            assert after[:5] == before[:5]
            assert after[5] ^ before[5] == 1 << (output_bit - 9)
            assert after[6:18] == before[6:18]
            assert (after[18] ^ after[17]) & (1 << output_bit) == 0
            accepted += 1
        assert accepted >= 4


def test_md4_m11_repair_controls_b5_high_bits():
    from Python.Set7.md4_first_round_repair import repair_after_word, round_two_b5
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    original = path_steps(generated)
    m11 = int.from_bytes(generated[44:48], "little")
    fixtures = (
        (
            29,
            1 << 29,
            -(1 << 16),
            "379d4f2460fc4d6ecb8fb8375ebe8fa02d637697aa3c4a9ec8a273c85f92b6c"
            "4c8ca120ad9d8e64b9b6d2b05ec63a13161a95be2af24642e02fc86301c176980",
        ),
        (
            30,
            1 << 31,
            1 << 18,
            "379d4f2460fc4d6ecb8fb8375ebe8fa02d637697aa3c4a9ec8a273c85f92b6c"
            "4c8ca120ad9d8e64b9b6d2b05ec63a15161a960e2af24682e02fc8a301c177080",
        ),
    )
    original_m12 = int.from_bytes(generated[48:52], "little")
    for bit, changed_b5, m12_delta, expected in fixtures:
        repaired = repair_after_word(generated, 11, m11 ^ (1 << bit))
        replay = path_steps(repaired)
        assert repaired.hex() == expected
        repaired_m12 = int.from_bytes(repaired[48:52], "little")
        assert (repaired_m12 - original_m12) & 0xFFFFFFFF == m12_delta & 0xFFFFFFFF
        assert replay[12:19] == original[12:19]
        assert replay[19] ^ original[19] == changed_b5
        assert round_two_b5(repaired) == replay[19]


def test_md4_production_m10_b5_high_bit_correction():
    import random

    from Python.Set7.md4_first_round_repair import (
        correct_b5_bit_with_m10,
        correct_b5_high_bit_with_m10,
    )
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    prepared = bytearray(generated)
    for index, delta in ((10, -(1 << 7)), (12, 1 << 18), (14, 1 << 18)):
        word = int.from_bytes(prepared[4 * index : 4 * index + 4], "little")
        prepared[4 * index : 4 * index + 4] = ((word + delta) & 0xFFFFFFFF).to_bytes(
            4, "little"
        )
    prepared = bytes(prepared)
    before = path_steps(prepared)
    after = path_steps(generated)
    assert correct_b5_high_bit_with_m10(prepared) == generated
    assert correct_b5_bit_with_m10(prepared, 31) == generated
    assert before[10] ^ after[10] == 1 << 18
    assert before[11:19] == after[11:19]
    assert before[19] ^ after[19] == 1 << 31
    with pytest.raises(ValueError, match="guards"):
        correct_b5_high_bit_with_m10(generated)
    with pytest.raises(ValueError, match="bit 28 or 31"):
        correct_b5_bit_with_m10(prepared, 29)
    rng = random.Random(0xB5)
    accepted = 0
    for _ in range(512):
        block = rng.randbytes(64)
        try:
            corrected = correct_b5_high_bit_with_m10(block)
        except ValueError:
            continue
        original_steps = path_steps(block)
        corrected_steps = path_steps(corrected)
        assert corrected_steps[10] ^ original_steps[10] == 1 << 18
        assert corrected_steps[11:19] == original_steps[11:19]
        assert (corrected_steps[19] ^ original_steps[19]) & (1 << 31)
        assert all(
            corrected[4 * index : 4 * index + 4] == block[4 * index : 4 * index + 4]
            for index in range(16)
            if index not in (10, 12, 14)
        )
        accepted += 1
    assert accepted >= 10
    bit28_prepared = bytes.fromhex(
        "d4de15ef8570ff89939bc5c3c88d30079e34dd15675d2f293fea844028289a1c6"
        "b303486344ad957432415f274fd4470727b9acbe11fff4c5a0db81cca437cb7"
    )
    bit28_expected = bytes.fromhex(
        "d4de15ef8570ff89939bc5c3c88d30079e34dd15675d2f293fea844028289a1c6"
        "b303486344ad957532415f274fd447072fb99cbe11fff4c5a8db71cca437cb7"
    )
    assert correct_b5_bit_with_m10(bit28_prepared, 28) == bit28_expected
    bit28_rng = random.Random(0xB528)
    accepted_bit28 = 0
    for _ in range(512):
        block = bit28_rng.randbytes(64)
        try:
            corrected = correct_b5_bit_with_m10(block, 28)
        except ValueError:
            continue
        before = path_steps(block)
        after = path_steps(corrected)
        assert after[10] ^ before[10] == 1 << 15
        assert after[11:19] == before[11:19]
        assert (after[19] ^ before[19]) & (1 << 28)
        accepted_bit28 += 1
    assert accepted_bit28 >= 10


def test_md4_production_m11_b5_bit29_correction():
    import random

    from Python.Set7.md4_first_round_repair import correct_b5_bit29_with_m11
    from Python.Set7.md4_path_conditions import path_steps

    prepared = bytes.fromhex(
        "642e8537329e587304685c500d064e8c36d3908139631966720392ac530ca604"
        "1008f75c473b9882aa5e7ea7df8307da2437ef1a4699feac5031bfd9401c55bf"
    )
    expected = bytes.fromhex(
        "642e8537329e587304685c500d064e8c36d3908139631966720392ac530ca604"
        "1008f75c473b9882aa5e7ea7df8307fa2437ee1a4699feac5031bfd9401c54bf"
    )
    assert correct_b5_bit29_with_m11(prepared) == expected
    old_guard_counterexample = bytes.fromhex(
        "5251de2fbe98a6015df7a45ca1cb9637cbb8ef57b2a8548edc053efba8eca13"
        "a2cf2a581cdd5b2ebcd3d3b898e9baf8edfbab21ff0c1c257a3c42b8fb957ae1f"
    )
    old = path_steps(old_guard_counterexample)
    mask = 1 << 16
    assert old[11] & mask == 0 and old[12] & mask == 0 and old[13] & mask
    assert old[10] & mask and old[9] & mask
    with pytest.raises(ValueError, match="c3/d3/b3/a4/d4 guards"):
        correct_b5_bit29_with_m11(old_guard_counterexample)
    rng = random.Random(0xB529)
    accepted = 0
    rejected = 0
    for _ in range(512):
        block = rng.randbytes(64)
        try:
            corrected = correct_b5_bit29_with_m11(block)
        except ValueError:
            rejected += 1
            continue
        before = path_steps(block)
        after = path_steps(corrected)
        assert after[11] ^ before[11] == 1 << 16
        assert after[12:19] == before[12:19]
        assert (after[19] ^ before[19]) & (1 << 29)
        assert all(
            corrected[4 * index : 4 * index + 4] == block[4 * index : 4 * index + 4]
            for index in range(16)
            if index not in (11, 12, 15)
        )
        accepted += 1
    assert accepted >= 8 and rejected > 0


def test_md4_m11_repair_b5_depends_exactly_on_repaired_m12():
    from Python.Set7.md4_first_round_repair import repair_after_word, round_two_b5
    from Python.Set7.md4_path_conditions import path_steps

    blocks = (
        md4_attack.solve().generated.left,
        md4_attack._paper_words(md4_attack.NAITO_LEFT_WORDS),
        bytes(64),
        bytes(range(64)),
    )
    for block in blocks:
        original = path_steps(block)
        assert round_two_b5(block) == original[19]
        m11 = int.from_bytes(block[44:48], "little")
        for bit in range(32):
            repaired = repair_after_word(block, 11, m11 ^ (1 << bit))
            replay = path_steps(repaired)
            assert replay[12:19] == original[12:19]
            assert round_two_b5(repaired) == replay[19]
            same_m12 = repaired[48:52] == block[48:52]
            assert (replay[19] == original[19]) == same_m12


def test_md4_naito_direct_masked_b3_candidate():
    from Python.Set7.md4_first_round_repair import (
        naito_incremental_b3_candidate,
        naito_masked_b3_candidate,
    )
    from Python.Set7.md4_path_conditions import path_steps

    generated = md4_attack.solve().generated.left
    baseline = path_steps(generated)
    free_input_bits = (
        4,
        5,
        11,
        13,
        14,
        15,
        16,
        17,
        18,
        19,
        20,
        21,
        22,
        23,
        24,
        25,
        26,
        27,
        30,
    )
    free_masks = tuple(1 << ((19 + bit) % 32) for bit in free_input_bits)
    all_free = 0
    for bit_mask in free_masks:
        all_free |= bit_mask
    assert all_free & (baseline[10] ^ baseline[9]) == 0
    assert all_free & baseline[12] == 0
    assert all_free & baseline[13] == all_free
    for mask in (0, *free_masks, free_masks[0] | free_masks[1], all_free):
        candidate = naito_masked_b3_candidate(generated, mask)
        assert naito_incremental_b3_candidate(generated, mask) == candidate
        replay = path_steps(candidate)
        assert replay[11] == baseline[11] ^ mask
        assert replay[12:16] == baseline[12:16]
        assert candidate[:44] == generated[:44]
        assert candidate[48:60] == generated[48:60]
    for index in range(64):
        mask = ((index * 0x9E3779B9) ^ (index << 7)) & all_free
        assert naito_incremental_b3_candidate(generated, mask) == (
            naito_masked_b3_candidate(generated, mask)
        )
    assert naito_masked_b3_candidate(generated, all_free).hex() == (
        "379d4f2460fc4d6ecb8fb8375ebe8fa02d637697aa3c4a9ec8a273c85f92b6c"
        "4c8ca120ad9d8e64b9b6d2b05fc3b1cd961a95ce2af24642e02fc863045dbebbf"
    )
    with pytest.raises(ValueError):
        naito_masked_b3_candidate(generated, 1 << 19)
    with pytest.raises(ValueError):
        naito_incremental_b3_candidate(generated, 1 << 19)
    with pytest.raises(ValueError):
        naito_masked_b3_candidate(generated, 1 << 32)
    with pytest.raises(ValueError):
        naito_incremental_b3_candidate(generated, 1 << 32)


def test_md4_manual_word_encoding_and_differential_edges():
    for words in (
        md4_attack.WANG_LEFT_WORDS,
        md4_attack.NAITO_LEFT_WORDS,
        md4_attack.NAITO_RANDOM_WORDS,
    ):
        assert md4_attack._paper_words_manual(words) == md4_attack._paper_words(words)
    for block in (bytes(64), bytes(range(64)), bytes([255] * 64)):
        assert md4_attack.apply_wang_differential_manual(block) == (
            md4_attack.apply_wang_differential(block)
        )
    with pytest.raises(ValueError):
        md4_attack._paper_words_manual("not hex")
    with pytest.raises(ValueError):
        md4_attack.apply_wang_differential_manual(bytes(63))


def test_exact_iid_retry_budgets_meet_and_predecessors_miss_2_to_minus_128():
    for failure, total, expected in ((1003, 1024, 4282), (3, 4, 309)):
        assert retry_budget(failure, total) == expected
        assert failure**expected * 2**128 <= total**expected
        assert failure ** (expected - 1) * 2**128 > total ** (expected - 1)


def test_rc4_standard_vector_estimator_and_whole_cookie_bound():
    assert rc4_bias.rc4(bytes(16), bytes.fromhex("0102030405")).hex() == (
        "b2396305f03dc027ccc3524a0a1118a8"
    )
    assert rc4_bias.rc4(bytes(32), bytes(range(1, 17))).hex() == (
        "9ac7cc9a609d1ef7b2932899cde41b975248c4959014126a6e8a84f11d1a9e1c"
    )
    long_stream = rc4_bias.rc4(bytes(272), bytes(range(1, 17)))
    assert long_stream[240:256].hex() == "065902e4b620f6cc36c8589f66432f2b"
    assert long_stream[256:272].hex() == "d39d566bc6bce3010768151549f3873f"
    second_key = bytes.fromhex("ebb46227c6cc8b37641910833222772a")
    second_stream = rc4_bias.rc4(bytes(256), second_key)
    assert second_stream[:16].hex() == "720c94b63edf44e131d950ca211a5a30"
    assert second_stream[240:256].hex() == "b3394a40aabf75cba42282ef25a0059f"
    modes = tuple(value ^ rc4_bias.Z16_BIAS for value in rc4_bias.COOKIE[:16])
    modes32 = tuple(value ^ rc4_bias.Z32_BIAS for value in rc4_bias.COOKIE[16:])
    assert rc4_bias.recover_from_modes(modes, modes32, len(rc4_bias.COOKIE)) == (
        rc4_bias.COOKIE
    )
    gap = Fraction(7, 160_000)
    assert rc4_bias.hoeffding_sample_budget(30, minimum_gap=gap) == 147_330_612_245
    assert rc4_bias.total_failure_sample_budget(30, minimum_gap=gap) == 626_938_866_939
    reference_gap = Fraction(2_608_348_203, 2**45)
    assert rc4_bias.total_failure_sample_budget(
        30, minimum_gap=reference_gap
    ) == 218_348_306_783
    for length in (1, 16, 17, 30, 32):
        budget = rc4_bias.hoeffding_sample_budget(length, minimum_gap=gap)
        histograms = length + (1 if length <= 16 else 2)
        exponent = 128 + (histograms * 255 - 1).bit_length()
        target = 2 * exponent * gap.denominator**2
        assert (budget - 1) * gap.numerator**2 < target
        assert target <= budget * gap.numerator**2
        total_budget = rc4_bias.total_failure_sample_budget(length, minimum_gap=gap)
        ordered = histograms * 256 * 255
        two_tail_exponent = 129 + (ordered - 1).bit_length()
        margin = total_budget * gap.numerator // (2 * gap.denominator)
        assert margin * margin >= 2 * total_budget * two_tail_exponent
        assert 2 * margin * gap.denominator <= total_budget * gap.numerator
    assert (
        rc4_bias.hoeffding_sample_budget(30, minimum_gap=Fraction(1, 10**20))
        > 2**63 - 1
    )
    with pytest.raises(TypeError):
        rc4_bias.hoeffding_sample_budget(30, minimum_gap=7 / 160_000)
    planning = rc4_bias.solve()
    conditional = rc4_bias.solve(minimum_gap=gap)
    assert conditional.sample_budget_per_alignment == 626_938_866_939
    assert rc4_bias.challenge56()  # implementation preflight; recovery is pending
    assert planning.recovered is None
    assert planning.candidate is None
    assert planning.sample_budget_per_alignment is None
    assert planning.oracle_queries == 1
    assert not planning.certified_empirically
    oracle = rc4_bias.Rc4CookieOracle()
    observed = rc4_bias.solve(sample_count=2, oracle=oracle)
    assert observed.recovered is None
    assert observed.candidate is not None
    assert len(observed.candidate) == len(rc4_bias.COOKIE)
    assert observed.oracle_queries == 1 + 2 * 17
    assert observed.calibrated_keystream_modes is not None
    assert not observed.certified_empirically
    comparisons = 32 * 256 * 255
    assert rc4_bias.mode_is_certified((1024, *([0] * 255)), comparisons=comparisons)
    assert not rc4_bias.mode_is_certified((2, *([0] * 255)), comparisons=comparisons)
    tied = [0] * 256
    tied[3] = tied[7] = 9
    assert rc4_bias._mode_and_margin(tuple(tied)) == (3, 0)


def test_rc4_full_distribution_estimator_survives_wrong_largest_bin():
    assert rc4_bias.correlation_sample_budget(Fraction(1, 2)) == 18177
    assert rc4_bias.correlation_sample_budget(Fraction(1, 2)) * Fraction(1, 2) ** 2 >= 4544
    assert rc4_bias.correlation_total_failure_budget(Fraction(1, 2)) == 72705
    total_n = rc4_bias.correlation_total_failure_budget(Fraction(1, 2))
    assert total_n * (Fraction(1, 2) / 16) ** 2 >= 71
    point_ciphertext = [0] * 256
    point_calibration = [0] * 256
    point_ciphertext[42] = point_calibration[0] = 4544
    assert rc4_bias.correlation_is_certified(
        tuple(point_ciphertext), tuple(point_calibration), radius=Fraction(1, 8)
    )
    assert not rc4_bias.correlation_is_certified(
        tuple(point_ciphertext), tuple(point_calibration), radius=Fraction(1, 16)
    )
    calibration = [1] * 256
    for value, count in ((0, 100), (1, 90), (2, 80), (4, 70), (8, 60)):
        calibration[value] = count
    ciphertext = [calibration[value ^ 42] for value in range(256)]
    ciphertext[42], ciphertext[43] = ciphertext[43], ciphertext[42]
    assert rc4_bias._mode_and_margin(tuple(ciphertext))[0] == 43
    assert rc4_bias.likelihood_byte(tuple(ciphertext), tuple(calibration)) == 42
    assert rc4_bias.likelihood_byte_exact(tuple(ciphertext), tuple(calibration)) == 42
    assert rc4_bias.correlation_byte(tuple(ciphertext), tuple(calibration)) == 42
    uniform = tuple([1] * 256)
    assert rc4_bias.likelihood_byte_exact(tuple(ciphertext), uniform) == 0
    assert rc4_bias.correlation_byte(tuple(ciphertext), uniform) == 0
    assert rc4_bias.recover_from_likelihood(
        (tuple(ciphertext),) * 16,
        (tuple(ciphertext),) * 14,
        tuple(calibration),
        tuple(calibration),
        30,
    ) == bytes([42] * 30)
    assert rc4_bias.recover_from_correlation(
        (tuple(ciphertext),) * 16,
        (tuple(ciphertext),) * 14,
        tuple(calibration),
        tuple(calibration),
        30,
    ) == bytes([42] * 30)
    reference16, reference32 = rc4_bias.reference_counts()
    assert sum(reference16) == sum(reference32) == 1 << 45
    assert max(range(256), key=reference16.__getitem__) == 0xF0
    assert max(range(256), key=reference32.__getitem__) == 0xE0
    assert rc4_bias.reference_observed_guard(reference16)
    assert rc4_bias.reference_observed_guard(reference32)
    flattened = list(reference32)
    runner_up = max((value for value in range(256) if value != 0xE0),
                    key=reference32.__getitem__)
    transfer = (reference32[0xE0] - reference32[runner_up]) // 2
    flattened[0xE0] -= transfer
    flattened[runner_up] += transfer
    assert not rc4_bias.reference_observed_guard(tuple(flattened))
    alternating = [(1 << 37) + (180_000_000 if value % 2 == 0 else -180_000_000)
                   for value in range(256)]
    alternating[0] += 3_000_000_000
    quotient, remainder = divmod(3_000_000_000, 255)
    for value in range(1, 256):
        alternating[value] -= quotient + (value <= remainder)
    assert sum(alternating) == 1 << 45
    assert min(alternating) >= 137_209_261_181
    assert max(alternating) <= 142_391_746_746
    assert alternating[0] - max(alternating[1:]) >= 2_592_348_203
    assert not rc4_bias.reference_observed_guard(tuple(alternating))
    point16 = [0] * 256
    point32 = [0] * 256
    point16[0xF0 ^ 42] = point32[0xE0 ^ 42] = 100
    assert rc4_bias.reference_likelihood_byte(tuple(point16), reference16) == 42
    assert rc4_bias.reference_likelihood_byte(tuple(point32), reference32) == 42
    for count in (min(reference16), max(reference16), reference32[224]):
        x = Fraction(count - (1 << 37), count + (1 << 37))
        polynomial = 2 * sum(x**odd / odd for odd in range(1, 16, 2))
        assert rc4_bias.reference_integer_weight(count) == polynomial * (1 << 96) // 1
    assert rc4_bias.reference_integer_likelihood_byte(tuple(point16), reference16) == 42
    assert rc4_bias.reference_integer_likelihood_byte(tuple(point32), reference32) == 42
    assert rc4_bias.reference_integer_likelihood_margin(
        tuple(point16), reference16
    ) == (42, 239_511_791_231_911_855_501_722_866_900)
    assert rc4_bias.reference_integer_likelihood_margin(
        (0,) * 256, reference16
    ) == (0, 0)
    assert rc4_bias.recover_from_reference(
        (tuple(point16),) * 16, (tuple(point32),), 17
    ) == bytes([42] * 17)
    with pytest.raises(ValueError, match="does not certify"):
        rc4_bias.solve(estimator="likelihood", minimum_gap=Fraction(1))

    class FixedKeyEntropy:
        def bytes(self, count: int) -> bytes:
            assert count == 16
            return bytes(range(1, 17))

    result = rc4_bias.solve(
        sample_count=2,
        oracle=rc4_bias.Rc4CookieOracle(entropy=FixedKeyEntropy()),
        estimator="likelihood",
    )
    assert result.candidate == rc4_bias.COOKIE
    assert result.recovered is None
    assert not result.certified_empirically
    correlation = rc4_bias.solve(
        sample_count=2,
        oracle=rc4_bias.Rc4CookieOracle(entropy=FixedKeyEntropy()),
        estimator="correlation",
    )
    assert correlation.candidate == rc4_bias.COOKIE
    assert correlation.recovered is None
    assert not correlation.certified_empirically
    reference = rc4_bias.solve(
        sample_count=2,
        oracle=rc4_bias.Rc4CookieOracle(b"A", FixedKeyEntropy()),
        estimator="reference",
    )
    assert reference.candidate is not None and len(reference.candidate) == 1
    assert reference.oracle_queries == 3  # one length probe, two ciphertexts
    assert reference.calibrated_keystream_modes is None
    assert reference.sample_budget_per_alignment == 1_016_985_400
    assert reference.recovered is None
    assert reference.reference_margins is not None
    assert len(reference.reference_margins) == 1
    assert reference.reference_margins[0] >= 0


@pytest.mark.parametrize("secret", [b"SEVENTEEN-BYTE!!!", rc4_bias.COOKIE])
def test_rc4_certified_recovery_with_point_mass_key_fixture(secret):
    class FixedKeyEntropy:
        def bytes(self, count: int) -> bytes:
            assert count == 16
            return bytes(range(1, 17))

        def below(self, bound: int) -> int:
            raise AssertionError(f"Unexpected bounded draw: {bound}")

    assert len(secret) in (17, 30)
    gap = Fraction(1, 1)  # A point-mass key distribution has an exact unit gap.
    samples = rc4_bias.total_failure_sample_budget(len(secret), minimum_gap=gap)
    assert samples == (1204)
    oracle = rc4_bias.Rc4CookieOracle(secret, FixedKeyEntropy())
    result = rc4_bias.solve(sample_count=samples, oracle=oracle, minimum_gap=gap)
    assert result.recovered == secret
    assert result.candidate == secret
    assert result.certified_empirically
    assert result.sample_budget_per_alignment == samples
    assert result.oracle_queries == 1 + min(16, len(secret)) * samples + samples


def test_rc4_reference_histograms_match_every_alignment():
    class FixedKeyEntropy:
        def bytes(self, count: int) -> bytes:
            assert count == 16
            return bytes(range(1, 17))

    secret = rc4_bias.COOKIE
    key = bytes(range(1, 17))
    oracle = rc4_bias.Rc4CookieOracle(secret, FixedKeyEntropy())
    z16, z32 = rc4_bias.collect_histograms(oracle, sample_count=2, length=len(secret))
    assert (len(z16), len(z32), oracle.queries) == (16, 14, 32)
    for index in range(16):
        ciphertext = rc4_bias.rc4(b"A" * (15 - index) + secret, key)
        assert z16[index] == tuple(2 if value == ciphertext[15] else 0 for value in range(256))
        if index < 14:
            assert z32[index] == tuple(2 if value == ciphertext[31] else 0 for value in range(256))


@pytest.fixture(scope="module")
def csharp_cli():
    root = Path(__file__).resolve().parents[1]
    subprocess.run(
        ["dotnet", "build", str(root / "CSharp"), "--no-restore"],
        cwd=root,
        capture_output=True,
        check=True,
    )
    return [
        "dotnet",
        str(root / "CSharp" / "bin" / "Debug" / "net10.0" / "Cryptopals.Education.dll"),
    ]


@pytest.mark.parametrize("episode", [None, *(f"7.{n}" for n in range(49, 57))])
def test_cli_output_matches_python(csharp_cli, tmp_path, episode):
    root = Path(__file__).resolve().parents[1]
    args = [] if episode is None else [episode]
    actual = subprocess.run(
        [*csharp_cli, "--set", "7", *args],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    )
    expected = subprocess.run(
        [sys.executable, "-m", "Python.Set7", *args],
        cwd=root,
        capture_output=True,
        check=True,
    )
    assert actual.stdout.replace(b"\r\n", b"\n") == expected.stdout.replace(
        b"\r\n", b"\n"
    )


def test_results_match_csharp(csharp_cli, tmp_path):
    c49 = mac_forgery.solve()
    c50 = javascript.forge()
    c51 = compression.solve()
    c52 = multicollision.solve()
    c53 = expandable.solve()
    c54 = herding.solve()
    c55 = md4_attack.solve()
    c56 = rc4_bias.solve()
    expected = {
        "challenge49": {
            "variable_iv": c49.variable_iv_accepted,
            "length_extension": c49.length_extension_accepted,
        },
        "challenge50": {"tag_hex": c50.tag.hex(), "forged_hex": c50.forged.hex()},
        "challenge51": {"stream_hex": c51.stream.hex(), "cbc_hex": c51.cbc.hex()},
        "challenge52": {
            "count": c52.count,
            "levels": c52.levels,
            "left_hex": c52.combined_left.hex(),
            "right_hex": c52.combined_right.hex(),
        },
        "challenge53": {
            "digest_hex": c53.digest.hex(),
            "bridge_index": c53.bridge_index,
            "expandable_blocks": c53.expandable_blocks,
        },
        "challenge54": {
            "commitment_hex": c54.commitment.hex(),
            "leaf_hex": c54.leaf.hex(),
            "total_blocks": c54.total_blocks,
        },
        "challenge55": {
            "digest_hex": c55.generated.digest.hex(),
            "attempts": c55.generated.attempts,
            "wang_budget": c55.wang_iid_attempts_128,
            "corrected_budget": c55.corrected_iid_attempts_128,
        },
        "challenge56": {
            "status": "pending",
            "recovered_hex": "" if c56.recovered is None else c56.recovered.hex(),
            "sample_budget": c56.sample_budget_per_alignment,
        },
    }
    actual = subprocess.run(
        [*csharp_cli, "--set", "7", "--json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(actual.stdout) == expected


def test_csharp_full_self_checks(csharp_cli):
    subprocess.run(
        [*csharp_cli, "--set", "7", "--test"], capture_output=True, check=True
    )
