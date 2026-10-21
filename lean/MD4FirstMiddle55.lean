import MD4A5FullLoop55

set_option autoImplicit false

namespace Cryptopals.MD4FirstMiddle55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4TargetBits55
open Cryptopals.MD4FirstLowGuards55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def a3Required : Word := bit 12 ||| bit 13 ||| bit 14 ||| bit 21
def a3Cleared : Word := bit 16 ||| bit 18 ||| bit 19 ||| bit 20
def a3Aligned : Word := bit 22 ||| bit 25

/-- Exact source target for a3: four set bits, four cleared bits, and two
    b2-aligned bits. -/
def a3Target (raw b2 : Word) : Word :=
  align ((raw ||| a3Required) &&& ~~~a3Cleared) b2 a3Aligned

def d3Required : Word :=
  bit 12 ||| bit 13 ||| bit 14 ||| bit 20 ||| bit 21 ||| bit 25
def d3Cleared : Word := bit 16 ||| bit 19 ||| bit 22
def d3AlignedEarly : Word := bit 29
def d3AlignedMulti : Word := bit 15 ||| bit 18

/-- Exact multi-step source target for d3. The six forced-one bits include
    bits 20, 21, and 25 as separate shifts in both host implementations. -/
def d3Target (raw a3 : Word) : Word :=
  let forced := (raw &&& ~~~d3Cleared) ||| d3Required
  let first := align forced a3 d3AlignedEarly
  align first a3 d3AlignedMulti

private theorem align_two_disjoint (raw reference left right : Word)
    (disjoint : left &&& right = 0) :
    align raw reference (left ||| right) =
      let first := raw ^^^ ((raw &&& left) ^^^ (reference &&& left))
      first ^^^ ((first &&& right) ^^^ (reference &&& right)) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hz := congrArg (fun word : Word => word.getLsbD index) disjoint
  simp only [BitVec.getLsbD_and] at hz
  simp only [align, BitVec.getLsbD_xor, BitVec.getLsbD_and,
    BitVec.getLsbD_or]
  cases raw.getLsbD index <;>
    cases reference.getLsbD index <;>
    cases left.getLsbD index <;>
    cases right.getLsbD index <;> simp_all

/-- The concise mask-alignment model equals the two source-shaped, sequential
    XOR assignments used in Python and C#. -/
theorem a3_target_host_formula (raw b2 : Word) :
    a3Target raw b2 =
      let forced := (raw ||| a3Required) &&& ~~~a3Cleared
      let after22 := forced ^^^
        ((forced &&& bit 22) ^^^ (b2 &&& bit 22))
      after22 ^^^ ((after22 &&& bit 25) ^^^ (b2 &&& bit 25)) := by
  unfold a3Target a3Aligned
  rw [align_two_disjoint _ _ (bit 22) (bit 25) (by decide +kernel)]

theorem d3_target_host_formula (raw a3 : Word) :
    d3Target raw a3 =
      let forced := (raw &&& ~~~d3Cleared) ||| d3Required
      let after29 := forced ^^^
        ((forced &&& bit 29) ^^^ (a3 &&& bit 29))
      let after15 := after29 ^^^
        ((after29 &&& bit 15) ^^^ (a3 &&& bit 15))
      after15 ^^^ ((after15 &&& bit 18) ^^^ (a3 &&& bit 18)) := by
  unfold d3Target d3AlignedEarly d3AlignedMulti
  rw [align_two_disjoint _ _ (bit 15) (bit 18) (by decide +kernel)]
  rfl

private theorem set_mask (raw selected : Word) :
    (raw ||| selected) &&& selected = selected := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases raw.getLsbD index <;>
    cases selected.getLsbD index <;> decide

/-- All four a3 forced-one bits are present, independently of the raw word. -/
theorem a3_target_required (raw b2 : Word) :
    a3Target raw b2 &&& a3Required = a3Required := by
  unfold a3Target
  rw [align_disjoint _ _ _ a3Required (by decide +kernel)]
  rw [clear_disjoint _ _ a3Required (by decide +kernel)]
  exact set_mask raw a3Required

theorem a3_target_cleared (raw b2 : Word) :
    a3Target raw b2 &&& a3Cleared = 0 := by
  unfold a3Target
  rw [align_disjoint _ _ _ a3Cleared (by decide +kernel)]
  exact clear_mask (raw ||| a3Required) a3Cleared

theorem a3_target_aligned (raw b2 : Word) :
    a3Target raw b2 &&& a3Aligned = b2 &&& a3Aligned := by
  exact align_mask _ b2 a3Aligned

/-- In particular, the corrected source sets d3 bits 20, 21, and 25. -/
theorem d3_target_required (raw a3 : Word) :
    d3Target raw a3 &&& d3Required = d3Required := by
  unfold d3Target
  rw [align_disjoint _ _ _ d3Required (by decide +kernel)]
  rw [align_disjoint _ _ _ d3Required (by decide +kernel)]
  exact set_mask _ d3Required

theorem d3_target_cleared (raw a3 : Word) :
    d3Target raw a3 &&& d3Cleared = 0 := by
  unfold d3Target
  rw [align_disjoint _ _ _ d3Cleared (by decide +kernel)]
  rw [align_disjoint _ _ _ d3Cleared (by decide +kernel)]
  rw [set_disjoint _ d3Required d3Cleared (by decide +kernel)]
  exact clear_mask raw d3Cleared

theorem d3_target_aligned_early (raw a3 : Word) :
    d3Target raw a3 &&& d3AlignedEarly =
      a3 &&& d3AlignedEarly := by
  unfold d3Target
  rw [align_disjoint _ _ _ d3AlignedEarly (by decide +kernel)]
  exact align_mask _ a3 d3AlignedEarly

theorem d3_target_aligned_multi (raw a3 : Word) :
    d3Target raw a3 &&& d3AlignedMulti =
      a3 &&& d3AlignedMulti := by
  unfold d3Target
  exact align_mask _ a3 d3AlignedMulti

/-- Replay the Python/C# inverse first-round word-8 target write. -/
def afterA3 (block : Block) : Block :=
  forceFirstRoundStep Cryptopals.MD4.initial block ⟨8, by decide⟩
    (a3Target (firstRoundPrefix Cryptopals.MD4.initial block 9)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1])

/-- Replay the Python/C# inverse first-round word-9 target write. -/
def afterD3 (block : Block) : Block :=
  let prior := afterA3 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨9, by decide⟩
    (d3Target (firstRoundPrefix Cryptopals.MD4.initial prior 10)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 9)[1])

def firstTen (block : Block) : Block :=
  afterD3 (Cryptopals.MD4FirstLowGuards55.firstEight block)

theorem after_a3_forces_target (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterA3 block) 9)[1] =
      a3Target (firstRoundPrefix Cryptopals.MD4.initial block 9)[1]
        (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] := by
  unfold afterA3
  exact force_first_round_step_forces_output
    Cryptopals.MD4.initial block ⟨8, by decide⟩ _

theorem after_d3_forces_target (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterD3 block) 10)[1] =
      d3Target (firstRoundPrefix Cryptopals.MD4.initial (afterA3 block) 10)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (afterA3 block) 9)[1] := by
  unfold afterD3
  exact force_first_round_step_forces_output
    Cryptopals.MD4.initial (afterA3 block) ⟨9, by decide⟩ _

theorem after_d3_preserves_a3 (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (afterD3 block) 9 =
      firstRoundPrefix Cryptopals.MD4.initial (afterA3 block) 9 := by
  unfold afterD3
  exact force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial (afterA3 block) ⟨9, by decide⟩ _ 9 (by decide)

theorem first_ten_preserves_low_guard (block : Block)
    (bitIndex : BitVec 5)
    (position : bitIndex = 9#5 ∨ bitIndex = 10#5) :
    Cryptopals.MD4C5LowLoop55.guards (firstTen block) bitIndex := by
  unfold firstTen afterD3 afterA3
  exact later_force_preserves_low_guard _ ⟨9, by decide⟩ (by decide) _
    bitIndex (later_force_preserves_low_guard _ ⟨8, by decide⟩
      (by decide) _ bitIndex
      (Cryptopals.MD4FirstLowGuards55.prepared_low_guards
        (Cryptopals.MD4FirstLowGuards55.afterA2 block)
        bitIndex position))

theorem first_ten_preserves_d5_prepared (block : Block) :
    Cryptopals.MD4A5Selector55.preparedForD5 (firstTen block) := by
  unfold firstTen afterD3 afterA3
  exact later_force_preserves_d5_prepared _ ⟨9, by decide⟩
    (by decide) _
    (later_force_preserves_d5_prepared _ ⟨8, by decide⟩
      (by decide) _ (first_eight_d5_prepared block))

theorem first_ten_a3_path (block : Block) :
    let earlier := Cryptopals.MD4FirstLowGuards55.firstEight block
    let a3 := (firstRoundPrefix Cryptopals.MD4.initial (firstTen block) 9)[1]
    a3 &&& a3Required = a3Required ∧
      a3 &&& a3Cleared = 0 ∧
      a3 &&& a3Aligned =
        (firstRoundPrefix Cryptopals.MD4.initial earlier 8)[1] &&&
          a3Aligned := by
  let earlier := Cryptopals.MD4FirstLowGuards55.firstEight block
  have output : (firstRoundPrefix Cryptopals.MD4.initial
      (firstTen block) 9)[1] =
      a3Target (firstRoundPrefix Cryptopals.MD4.initial earlier 9)[1]
        (firstRoundPrefix Cryptopals.MD4.initial earlier 8)[1] := by
    unfold firstTen
    rw [after_d3_preserves_a3]
    exact after_a3_forces_target earlier
  dsimp only
  rw [output]
  exact ⟨a3_target_required _ _, a3_target_cleared _ _,
    a3_target_aligned _ _⟩

theorem first_ten_d3_path (block : Block) :
    let d3 := (firstRoundPrefix Cryptopals.MD4.initial (firstTen block) 10)[1]
    let a3 := (firstRoundPrefix Cryptopals.MD4.initial (firstTen block) 9)[1]
    d3 &&& d3Required = d3Required ∧
      d3 &&& d3Cleared = 0 ∧
      d3 &&& d3AlignedEarly = a3 &&& d3AlignedEarly ∧
      d3 &&& d3AlignedMulti = a3 &&& d3AlignedMulti := by
  let earlier := Cryptopals.MD4FirstLowGuards55.firstEight block
  have output : (firstRoundPrefix Cryptopals.MD4.initial
      (firstTen block) 10)[1] =
      d3Target (firstRoundPrefix Cryptopals.MD4.initial
        (afterA3 earlier) 10)[1]
        (firstRoundPrefix Cryptopals.MD4.initial
          (afterA3 earlier) 9)[1] := by
    exact after_d3_forces_target earlier
  dsimp only
  rw [output]
  rw [show (firstRoundPrefix Cryptopals.MD4.initial (firstTen block) 9)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial (afterA3 earlier) 9)[1] by
    unfold firstTen
    rw [after_d3_preserves_a3]]
  exact ⟨d3_target_required _ _, d3_target_cleared _ _,
    d3_target_aligned_early _ _, d3_target_aligned_multi _ _⟩

end Cryptopals.MD4FirstMiddle55
