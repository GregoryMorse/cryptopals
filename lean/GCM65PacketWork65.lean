import GF128BitWork63

set_option autoImplicit false

namespace Cryptopals.GCM65PacketWork65

open GF128Bit GF128BitWork63

/-- The word-level manual GHASH recurrence, with the length block included
in the supplied list. -/
def ghashWords (key state : Word) : List Word → Word
  | [] => state
  | block :: rest => ghashWords key (multiply (state ^^^ block) key) rest

/-- A source-shaped recurrence charging the 128-bit state XOR and the
already verified manual field-multiplication bit-position work. -/
def ghashWithWork (key state : Word) : List Word → Word × Nat
  | [] => (state, 0)
  | block :: rest =>
      let product := multiplyWithWork (state ^^^ block) key
      let later := ghashWithWork key product.result rest
      (later.1, later.2 + 128 + bitUnits product)

theorem ghash_with_work_result (key state : Word) (blocks : List Word) :
    (ghashWithWork key state blocks).1 = ghashWords key state blocks := by
  induction blocks generalizing state with
  | nil => rfl
  | cons block rest ih =>
      simp only [ghashWithWork, ghashWords]
      rw [ih, multiply_work_result]

theorem ghash_with_work_bit_units (key state : Word) (blocks : List Word) :
    (ghashWithWork key state blocks).2 ≤ 98688 * blocks.length := by
  induction blocks generalizing state with
  | nil => simp [ghashWithWork]
  | cons block rest ih =>
      have product := multiply_work_bit_units_le (state ^^^ block) key
      have later := ih (multiplyWithWork (state ^^^ block) key).result
      simp only [ghashWithWork, List.length_cons]
      omega

/-- A 2^17-block ciphertext with no associated data adds one length block. -/
theorem full_packet_ghash_bit_units (key state : Word) (blocks : List Word)
    (blockCount : blocks.length ≤ 131073) :
    (ghashWithWork key state blocks).2 ≤ 12935332224 := by
  have bound := ghash_with_work_bit_units key state blocks
  omega

def packetGhashUnits (key : Word) (packets : List (List Word)) : Nat :=
  (packets.map (fun blocks => (ghashWithWork key 0 blocks).2)).sum

theorem packet_ghash_units_le_count (key : Word)
    (packets : List (List Word))
    (blockCount : ∀ blocks ∈ packets, blocks.length ≤ 131073) :
    packetGhashUnits key packets ≤ 12935332224 * packets.length := by
  induction packets with
  | nil => simp [packetGhashUnits]
  | cons blocks rest ih =>
      have head := full_packet_ghash_bit_units key 0 blocks
        (blockCount blocks (by simp))
      have tailBound : ∀ other ∈ rest, other.length ≤ 131073 := by
        intro other member
        exact blockCount other (by simp [member])
      have tail := ih tailBound
      simp only [packetGhashUnits, List.map_cons, List.sum_cons,
        List.length_cons] at *
      omega

/-- Seven full GHASH computations cover the two source packet creations,
baseline admission, affine check, fallback check, and two final audits.
The host-call count and block lengths remain explicit source premises. -/
theorem challenge_ghash_bit_units (key : Word) (packets : List (List Word))
    (packetCount : packets.length ≤ 7)
    (blockCount : ∀ blocks ∈ packets, blocks.length ≤ 131073) :
    packetGhashUnits key packets ≤ 90547325568 := by
  have perPacket := packet_ghash_units_le_count key packets blockCount
  omega

end Cryptopals.GCM65PacketWork65
