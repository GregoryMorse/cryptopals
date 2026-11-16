import Solution2_10
import Solution1_8

namespace Cryptopals.ModeDetection
open Cryptopals.FixedXor
abbrev Block := Cryptopals.AES128.State

theorem probe_blocks_inside (prefixLength : Nat)
    (low : 5 ≤ prefixLength) (high : prefixLength ≤ 10)
    (block : Fin 3) (offset : Fin 16) :
    prefixLength ≤ 16 * (block.val + 1) + offset.val ∧
      16 * (block.val + 1) + offset.val < prefixLength + 64 := by omega

theorem second_probe_blocks_inside (prefixLength : Nat)
    (low : 5 ≤ prefixLength) (high : prefixLength ≤ 10)
    (block : Fin 3) (offset : Fin 16) :
    prefixLength + 64 ≤ 16 * (block.val + 5) + offset.val ∧
      16 * (block.val + 5) + offset.val < prefixLength + 128 := by omega

def aBlock : Block := Vector.replicate 16 0x41
def bBlock : Block := Vector.replicate 16 0x42

def mixedBlock (prefixLength : Nat) : Block :=
  Vector.ofFn fun index => if index.val < prefixLength then 0x41 else 0x42

def probeByte (prefixLength position : Nat) : Byte :=
  if position < prefixLength + 64 then 0x41 else 0x42

def alignedProbeBlock (prefixLength block : Nat) : Block :=
  Vector.ofFn fun index => probeByte prefixLength (16 * block + index.val)

def oracleByte (prefixLength : Nat) (prefixBytes suffixBytes : Nat → Byte) (position : Nat) : Byte :=
  if position < prefixLength then prefixBytes position
  else if position < prefixLength + 64 then 0x41
  else if position < prefixLength + 128 then 0x42
  else suffixBytes (position - prefixLength - 128)

def oracleBlock (prefixLength : Nat) (prefixBytes suffixBytes : Nat → Byte) (block : Nat) : Block :=
  Vector.ofFn fun index => oracleByte prefixLength prefixBytes suffixBytes (16 * block + index.val)

theorem oracle_probe_block_eq_aligned (prefixLength block : Nat)
    (prefixBytes suffixBytes : Nat → Byte)
    (low : 5 ≤ prefixLength) (high : prefixLength ≤ 10)
    (range : 1 ≤ block ∧ block ≤ 7) :
    oracleBlock prefixLength prefixBytes suffixBytes block = alignedProbeBlock prefixLength block := by
  apply Vector.ext
  intro index bound
  have inside : prefixLength ≤ 16 * block + index ∧
      16 * block + index < prefixLength + 128 := by omega
  simp [oracleBlock, alignedProbeBlock, oracleByte, probeByte,
    Nat.not_lt.mpr inside.1, inside.2]

theorem block4_is_mixed (prefixLength : Nat) :
    alignedProbeBlock prefixLength 4 = mixedBlock prefixLength := by
  apply Vector.ext
  intro index bound
  simp only [alignedProbeBlock, mixedBlock, probeByte, Vector.getElem_ofFn]
  have position : 16 * 4 + index < prefixLength + 64 ↔ index < prefixLength := by omega
  simp [position]

theorem blocks1_to3_are_a (prefixLength block : Nat)
    (low : 5 ≤ prefixLength) (high : prefixLength ≤ 10)
    (range : 1 ≤ block ∧ block ≤ 3) :
    alignedProbeBlock prefixLength block = aBlock := by
  apply Vector.ext
  intro index bound
  simp only [alignedProbeBlock, aBlock, probeByte, Vector.getElem_ofFn,
    Vector.getElem_replicate]
  have inside : 16 * block + index < prefixLength + 64 := by omega
  simp [inside]

theorem blocks5_to7_are_b (prefixLength block : Nat)
    (low : 5 ≤ prefixLength) (high : prefixLength ≤ 10)
    (range : 5 ≤ block ∧ block ≤ 7) :
    alignedProbeBlock prefixLength block = bBlock := by
  apply Vector.ext
  intro index bound
  simp only [alignedProbeBlock, bBlock, probeByte, Vector.getElem_ofFn,
    Vector.getElem_replicate]
  have outside : ¬(16 * block + index < prefixLength + 64) := by omega
  simp [outside]

theorem mixedBlock_ne_bBlock (prefixLength : Nat) (positive : 0 < prefixLength) :
    mixedBlock prefixLength ≠ bBlock := by
  intro equal
  have first := congrArg (fun state : Block => state[0]) equal
  simp [mixedBlock, bBlock, positive] at first

theorem ecb_boundary_detector_accepts (key : Block) (prefixLength : Nat)
    (positive : 0 < prefixLength) :
    let boundary := Cryptopals.AES128.encrypt key (mixedBlock prefixLength)
    let repeated := Cryptopals.AES128.encrypt key bBlock
    repeated = repeated ∧ boundary ≠ repeated := by
  constructor
  · rfl
  · intro equal
    exact mixedBlock_ne_bBlock prefixLength positive
      (Cryptopals.AES128.encrypt_injective key _ _ equal)

theorem ecb_repeated_blocks_detected (key plaintext : Block) :
    0 < Cryptopals.DetectECB.collisionPairs
      (Cryptopals.ECB.encrypt key [plaintext, plaintext, plaintext]) := by
  simp [Cryptopals.ECB.encrypt, Cryptopals.DetectECB.collisionPairs]

theorem ecb_two_distinct_runs (key first second : Block) (different : first ≠ second) :
    ∃ firstCipher secondCipher : Block,
      firstCipher ≠ secondCipher ∧
      Cryptopals.ECB.encrypt key [first, first, first, second, second, second] =
        [firstCipher, firstCipher, firstCipher,
         secondCipher, secondCipher, secondCipher] := by
  refine ⟨Cryptopals.AES128.encrypt key first,
    Cryptopals.AES128.encrypt key second, ?_, rfl⟩
  intro equal
  exact different (Cryptopals.AES128.encrypt_injective key first second equal)

theorem cbc_equal_consecutive_implies_previous (key block previous : Block)
    (equal :
      let first := Cryptopals.AES128.encrypt key (Cryptopals.CBC.xorBlock block previous)
      Cryptopals.AES128.encrypt key (Cryptopals.CBC.xorBlock block first) = first) :
    previous = Cryptopals.AES128.encrypt key (Cryptopals.CBC.xorBlock block previous) := by
  let first := Cryptopals.AES128.encrypt key (Cryptopals.CBC.xorBlock block previous)
  have inputs : Cryptopals.CBC.xorBlock block first =
      Cryptopals.CBC.xorBlock block previous :=
    Cryptopals.AES128.encrypt_injective key _ _ equal
  calc
    previous = Cryptopals.CBC.xorBlock
        (Cryptopals.CBC.xorBlock previous block) block := by
          rw [Cryptopals.CBC.xorBlock_twice]
    _ = Cryptopals.CBC.xorBlock
        (Cryptopals.CBC.xorBlock block previous) block := by
          rw [Cryptopals.CBC.xorBlock_comm previous block]
    _ = Cryptopals.CBC.xorBlock
        (Cryptopals.CBC.xorBlock block first) block := by rw [inputs]
    _ = first := by rw [Cryptopals.CBC.xorBlock_comm block first,
      Cryptopals.CBC.xorBlock_twice]

theorem cbc_boundary_detector_rejects (key block previous : Block) :
    let first := Cryptopals.AES128.encrypt key (Cryptopals.CBC.xorBlock block previous)
    let second := Cryptopals.AES128.encrypt key (Cryptopals.CBC.xorBlock block first)
    ¬(second = first ∧ previous ≠ first) := by
  dsimp only
  intro pair
  exact pair.2 (cbc_equal_consecutive_implies_previous key block previous pair.1)

def detectedECB (c1 c2 c3 c4 c5 c6 c7 : Block) : Prop :=
  c1 = c2 ∧ c2 = c3 ∧ c5 = c6 ∧ c6 = c7 ∧ c4 ≠ c5

theorem ecb_detector_correct (key : Block) (prefixLength : Nat)
    (low : 5 ≤ prefixLength) (high : prefixLength ≤ 10) :
    detectedECB
      (Cryptopals.AES128.encrypt key (alignedProbeBlock prefixLength 1))
      (Cryptopals.AES128.encrypt key (alignedProbeBlock prefixLength 2))
      (Cryptopals.AES128.encrypt key (alignedProbeBlock prefixLength 3))
      (Cryptopals.AES128.encrypt key (alignedProbeBlock prefixLength 4))
      (Cryptopals.AES128.encrypt key (alignedProbeBlock prefixLength 5))
      (Cryptopals.AES128.encrypt key (alignedProbeBlock prefixLength 6))
      (Cryptopals.AES128.encrypt key (alignedProbeBlock prefixLength 7)) := by
  have different := (ecb_boundary_detector_accepts key prefixLength (by omega)).2
  simpa [detectedECB,
    blocks1_to3_are_a prefixLength 1 low high (by omega),
    blocks1_to3_are_a prefixLength 2 low high (by omega),
    blocks1_to3_are_a prefixLength 3 low high (by omega),
    block4_is_mixed,
    blocks5_to7_are_b prefixLength 5 low high (by omega),
    blocks5_to7_are_b prefixLength 6 low high (by omega),
    blocks5_to7_are_b prefixLength 7 low high (by omega)] using different

theorem oracle_ecb_detector_correct (key : Block) (prefixLength : Nat)
    (prefixBytes suffixBytes : Nat → Byte)
    (low : 5 ≤ prefixLength) (high : prefixLength ≤ 10) :
    detectedECB
      (Cryptopals.AES128.encrypt key (oracleBlock prefixLength prefixBytes suffixBytes 1))
      (Cryptopals.AES128.encrypt key (oracleBlock prefixLength prefixBytes suffixBytes 2))
      (Cryptopals.AES128.encrypt key (oracleBlock prefixLength prefixBytes suffixBytes 3))
      (Cryptopals.AES128.encrypt key (oracleBlock prefixLength prefixBytes suffixBytes 4))
      (Cryptopals.AES128.encrypt key (oracleBlock prefixLength prefixBytes suffixBytes 5))
      (Cryptopals.AES128.encrypt key (oracleBlock prefixLength prefixBytes suffixBytes 6))
      (Cryptopals.AES128.encrypt key (oracleBlock prefixLength prefixBytes suffixBytes 7)) := by
  simpa only [oracle_probe_block_eq_aligned prefixLength 1 prefixBytes suffixBytes
      low high (by omega),
    oracle_probe_block_eq_aligned prefixLength 2 prefixBytes suffixBytes low high (by omega),
    oracle_probe_block_eq_aligned prefixLength 3 prefixBytes suffixBytes low high (by omega),
    oracle_probe_block_eq_aligned prefixLength 4 prefixBytes suffixBytes low high (by omega),
    oracle_probe_block_eq_aligned prefixLength 5 prefixBytes suffixBytes low high (by omega),
    oracle_probe_block_eq_aligned prefixLength 6 prefixBytes suffixBytes low high (by omega),
    oracle_probe_block_eq_aligned prefixLength 7 prefixBytes suffixBytes low high (by omega)]
    using ecb_detector_correct key prefixLength low high

theorem cbc_detector_no_false_positive (key block previous c1 c2 c3 c7 : Block) :
    let c5 := Cryptopals.AES128.encrypt key (Cryptopals.CBC.xorBlock block previous)
    let c6 := Cryptopals.AES128.encrypt key (Cryptopals.CBC.xorBlock block c5)
    ¬detectedECB c1 c2 c3 previous c5 c6 c7 := by
  dsimp only [detectedECB]
  intro h
  exact h.2.2.2.2 (cbc_equal_consecutive_implies_previous key block previous h.2.2.1.symm)

def zeroBlock : Block := Vector.replicate 16 0

theorem xorBlock_self (value : Block) : Cryptopals.CBC.xorBlock value value = zeroBlock := by
  apply Vector.ext
  intro index bound
  simp [Cryptopals.CBC.xorBlock, zeroBlock]

-- Repetition is evidence for ECB, not an impossible event under CBC.
-- Choose IV = E_k(0), and repeat that same value as the plaintext block.
theorem cbc_can_repeat (key : Block) :
    let iv := Cryptopals.AES128.encrypt key zeroBlock
    Cryptopals.CBC.encrypt key iv [iv, iv, iv] = [iv, iv, iv] := by
  dsimp only
  simp only [Cryptopals.CBC.encrypt, xorBlock_self]

def run : IO Unit := IO.println "Three aligned probe blocks detect ECB; CBC repetition is possible."

end Cryptopals.ModeDetection
