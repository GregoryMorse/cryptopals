import GCM65PacketWork65

set_option autoImplicit false

namespace Cryptopals.GCM65AESPacketWork65

open Cryptopals.GCM65PacketWork65

def ciphertextBlocks (byteCount : Nat) : Nat := (byteCount + 15) / 16

theorem source_ciphertext_block_counts :
    ciphertextBlocks (16 * 131072 - 8) = 131072 ∧
      ciphertextBlocks (16 * 131072) = 131072 := by
  decide

/-- Source call shapes: `Encrypt` performs one CTR pass and two standalone
AES blocks; the current `Authenticate` performs two CTR passes and then the
same two standalone blocks. `AuthenticationKey` costs one block. -/
inductive AesCall where
  | encrypt (byteCount : Nat)
  | authenticate (byteCount : Nat)
  | authenticationKey

def aesBlocks : AesCall → Nat
  | .encrypt bytes => ciphertextBlocks bytes + 2
  | .authenticate bytes => 2 * ciphertextBlocks bytes + 2
  | .authenticationKey => 1

/-- The two victim packets, baseline admission, affine and fallback packet
checks, two final audits, and three separate authentication-key reads. -/
def challengeCalls : List AesCall :=
  [.encrypt (16 * 131072 - 8), .encrypt (16 * 131072),
    .authenticate (16 * 131072), .authenticate (16 * 131072),
    .authenticate (16 * 131072), .authenticate (16 * 131072),
    .authenticate (16 * 131072),
    .authenticationKey, .authenticationKey, .authenticationKey]

def challengeAesBlocks : Nat := (challengeCalls.map aesBlocks).sum

theorem challenge_aes_blocks_exact : challengeAesBlocks = 1572881 := by
  decide

/-- The manual AES-128 implementation performs 200 S-box table reads per
encrypted block including Python's per-block key expansion. Charge every
read as a full 256-entry scan of 16-bit cells. The remaining source-shaped
round loops use at most 170 key-schedule XORs, 176 round-key XORs, 540
mix-column XORs, 160 row moves, and 154 `xtime` calls at four primitives
each. Another 4,096 byte primitives cover state/key copies, output
conversion, indexing and loop bookkeeping. C# reuses expanded keys within
an ECB call, so this also bounds its manual route. These are bit-position
charges, not wall-clock cycles. -/
def manualAesBlockBitUnits : Nat :=
  200 * (256 * 16) + (170 + 176 + 540 + 160 + 154 * 4 + 4096) * 16

theorem manual_aes_block_bit_units_le :
    manualAesBlockBitUnits ≤ 1048576 := by
  decide

def challengeManualAesBitUnits : Nat :=
  challengeAesBlocks * manualAesBlockBitUnits

theorem challenge_manual_aes_bit_units_cap :
    challengeManualAesBitUnits ≤ 1649285267456 := by
  have blocks := challenge_aes_blocks_exact
  have charge := manual_aes_block_bit_units_le
  unfold challengeManualAesBitUnits
  rw [blocks]
  omega

/-- Packet-core subtotal for the unchanged two-CTR authentication path.
The seven GHASH lists and their block limits are explicit premises;
counter/stream XOR, block conversion, allocation, and source-call
correspondence remain separate. -/
theorem aes_ghash_packet_subtotal (key : GF128Bit.Word)
    (packets : List (List GF128Bit.Word))
    (packetCount : packets.length ≤ 7)
    (blockCount : ∀ blocks ∈ packets, blocks.length ≤ 131073) :
    challengeManualAesBitUnits + packetGhashUnits key packets ≤
      1739832593024 := by
  have aes := challenge_manual_aes_bit_units_cap
  have ghash := challenge_ghash_bit_units key packets packetCount blockCount
  omega

/-- Twelve full-length CTR passes: two initial encryptions and two passes
for each of the five source `Authenticate` calls. At most 384 bit positions
per block cover the 32-bit counter update, counter-byte copy and 128-bit
plaintext/ciphertext XOR on the manual route. -/
def challengeCtrBitUnits : Nat := 12 * 131072 * 384

/-- Seven GHASH block conversions, 17 AES-output field conversions, seven
tag output conversions and seven length-block encodings. Each conversion
receives 8,192 bit positions, covering the 16-byte source loops and the
128-bit shift/OR assembly. Seven tag comparisons/XORs receive 256 each. -/
def challengePacketAuxBitUnits : Nat :=
  challengeCtrBitUnits + (7 * 131073 + 17 + 7 + 7) * 8192 + 7 * 256

theorem challenge_packet_aux_bit_units_exact :
    challengePacketAuxBitUnits = 8120485632 := by
  decide

/-- Fixed-width manual packet arithmetic subtotal for the unchanged source
call tree. The packet-list/count premises are discharged separately by the
source correspondence. Host allocation, library internals and unrelated
Challenge 64 matrix work are outside this bound. -/
theorem source_shape_packet_bit_units_cap (key : GF128Bit.Word)
    (packets : List (List GF128Bit.Word))
    (packetCount : packets.length ≤ 7)
    (blockCount : ∀ blocks ∈ packets, blocks.length ≤ 131073) :
    challengeManualAesBitUnits + packetGhashUnits key packets +
        challengePacketAuxBitUnits ≤ 1748000000000 := by
  have core := aes_ghash_packet_subtotal key packets packetCount blockCount
  have aux := challenge_packet_aux_bit_units_exact
  omega

end Cryptopals.GCM65AESPacketWork65
