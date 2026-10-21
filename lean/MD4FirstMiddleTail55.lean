import MD4FirstMiddle55

set_option autoImplicit false

namespace Cryptopals.MD4FirstMiddleTail55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4TargetBits55
open Cryptopals.MD4FirstLowGuards55
open Cryptopals.MD4FirstMiddle55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

/-- The source repeats exactly these nineteen bit positions in c3 and a4. -/
def shield : Word := Cryptopals.MD4FirstM14Guards55.d4ForcedOnes

theorem shield_source_bits : shield =
    ((1 : Word) <<< 15) - 1 ||| bit 17 ||| bit 23 ||| bit 24 ||| bit 30 := by
  decide +kernel

theorem shield_enumerated : shield =
    (List.range 15).foldl (fun mask index => mask ||| bit index) (0 : Word) |||
      bit 17 ||| bit 23 ||| bit 24 ||| bit 30 := by
  exact Cryptopals.MD4FirstM14Guards55.d4_forced_ones_exact

private theorem align_host_xor (raw reference selected : Word) :
    align raw reference selected =
      raw ^^^ ((raw ^^^ reference) &&& selected) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [align, BitVec.getLsbD_xor, BitVec.getLsbD_and]
  cases raw.getLsbD index <;>
    cases reference.getLsbD index <;>
    cases selected.getLsbD index <;> decide

def c3Required : Word := bit 16 ||| bit 29
def c3BaseClear : Word := bit 19 ||| bit 20 ||| bit 21 ||| bit 22 ||| bit 25
def c3MultiClear : Word := bit 15 ||| bit 18

/-- Exact Naito/multi-step c3 target, including the 19-bit d3 shield. -/
def c3Target (raw d3 : Word) : Word :=
  let first := (raw &&& ~~~c3BaseClear) ||| c3Required
  let second := align first d3 (bit 31)
  let third := second &&& ~~~c3MultiClear
  align third d3 shield

def b3BaseSet : Word := bit 20 ||| bit 21 ||| bit 25
def b3BaseClear : Word := bit 19 ||| bit 29 ||| bit 31
def b3MultiSet : Word := bit 15 ||| bit 18 ||| bit 26 ||| bit 27

/-- Exact Naito/multi-step b3 target. -/
def b3Target (raw c3 : Word) : Word :=
  let first := (raw ||| b3BaseSet) &&& ~~~b3BaseClear
  let second := align first c3 (bit 22)
  (second ||| b3MultiSet) &&& ~~~(bit 16)

def a4BaseClear : Word := bit 22 ||| bit 25 ||| bit 31
def a4Aligned : Word := bit 26 ||| bit 28
def a4MultiSet : Word := bit 15 ||| bit 18

/-- Exact Naito/multi-step a4 target, clearing the full third-round shield. -/
def a4Target (raw b3 : Word) : Word :=
  let first := (raw ||| bit 29) &&& ~~~a4BaseClear
  let second := align first b3 a4Aligned
  let third := (second ||| a4MultiSet) &&& ~~~(bit 16)
  third &&& ~~~shield

theorem c3_target_host_formula (raw d3 : Word) :
    c3Target raw d3 =
      let first := (raw &&& ~~~c3BaseClear) ||| c3Required
      let second := first ^^^ ((first ^^^ d3) &&& bit 31)
      let third := second &&& ~~~c3MultiClear
      third ^^^ ((third ^^^ d3) &&& shield) := by
  unfold c3Target
  rw [align_host_xor, align_host_xor]

theorem b3_target_host_formula (raw c3 : Word) :
    b3Target raw c3 =
      let first := (raw ||| b3BaseSet) &&& ~~~b3BaseClear
      let second := first ^^^ ((first ^^^ c3) &&& bit 22)
      (second ||| b3MultiSet) &&& ~~~(bit 16) := by
  unfold b3Target
  dsimp only
  rw [align_host_xor]

theorem a4_target_host_formula (raw b3 : Word) :
    a4Target raw b3 =
      let first := (raw ||| bit 29) &&& ~~~a4BaseClear
      let second := first ^^^ ((first ^^^ b3) &&& a4Aligned)
      let third := (second ||| a4MultiSet) &&& ~~~(bit 16)
      third &&& ~~~shield := by
  unfold a4Target
  dsimp only
  rw [align_host_xor]

private theorem set_mask (raw selected : Word) :
    (raw ||| selected) &&& selected = selected := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases raw.getLsbD index <;>
    cases selected.getLsbD index <;> decide

theorem c3_target_required (raw d3 : Word) :
    c3Target raw d3 &&& c3Required = c3Required := by
  unfold c3Target
  rw [align_disjoint _ _ shield c3Required (by decide +kernel)]
  rw [clear_disjoint _ c3MultiClear c3Required (by decide +kernel)]
  rw [align_disjoint _ _ (bit 31) c3Required (by decide +kernel)]
  exact set_mask _ c3Required

theorem c3_target_base_cleared (raw d3 : Word) :
    c3Target raw d3 &&& c3BaseClear = 0 := by
  unfold c3Target
  rw [align_disjoint _ _ shield c3BaseClear (by decide +kernel)]
  rw [clear_disjoint _ c3MultiClear c3BaseClear (by decide +kernel)]
  rw [align_disjoint _ _ (bit 31) c3BaseClear (by decide +kernel)]
  rw [set_disjoint _ c3Required c3BaseClear (by decide +kernel)]
  exact clear_mask raw c3BaseClear

theorem c3_target_multi_cleared (raw d3 : Word) :
    c3Target raw d3 &&& c3MultiClear = 0 := by
  unfold c3Target
  rw [align_disjoint _ _ shield c3MultiClear (by decide +kernel)]
  exact clear_mask _ c3MultiClear

theorem c3_target_aligned_high (raw d3 : Word) :
    c3Target raw d3 &&& bit 31 = d3 &&& bit 31 := by
  unfold c3Target
  rw [align_disjoint _ _ shield (bit 31) (by decide +kernel)]
  rw [clear_disjoint _ c3MultiClear (bit 31) (by decide +kernel)]
  exact align_mask _ d3 (bit 31)

theorem c3_target_aligned_shield (raw d3 : Word) :
    c3Target raw d3 &&& shield = d3 &&& shield := by
  unfold c3Target
  exact align_mask _ d3 shield

theorem b3_target_base_set (raw c3 : Word) :
    b3Target raw c3 &&& b3BaseSet = b3BaseSet := by
  unfold b3Target
  rw [clear_disjoint _ (bit 16) b3BaseSet (by decide +kernel)]
  rw [set_disjoint _ b3MultiSet b3BaseSet (by decide +kernel)]
  rw [align_disjoint _ _ (bit 22) b3BaseSet (by decide +kernel)]
  rw [clear_disjoint _ b3BaseClear b3BaseSet (by decide +kernel)]
  exact set_mask _ b3BaseSet

theorem b3_target_multi_set (raw c3 : Word) :
    b3Target raw c3 &&& b3MultiSet = b3MultiSet := by
  unfold b3Target
  rw [clear_disjoint _ (bit 16) b3MultiSet (by decide +kernel)]
  exact set_mask _ b3MultiSet

theorem b3_target_base_cleared (raw c3 : Word) :
    b3Target raw c3 &&& b3BaseClear = 0 := by
  unfold b3Target
  rw [clear_disjoint _ (bit 16) b3BaseClear (by decide +kernel)]
  rw [set_disjoint _ b3MultiSet b3BaseClear (by decide +kernel)]
  rw [align_disjoint _ _ (bit 22) b3BaseClear (by decide +kernel)]
  exact clear_mask (raw ||| b3BaseSet) b3BaseClear

theorem b3_target_bit16_cleared (raw c3 : Word) :
    b3Target raw c3 &&& bit 16 = 0 := by
  unfold b3Target
  exact clear_mask _ (bit 16)

theorem b3_target_aligned (raw c3 : Word) :
    b3Target raw c3 &&& bit 22 = c3 &&& bit 22 := by
  unfold b3Target
  rw [clear_disjoint _ (bit 16) (bit 22) (by decide +kernel)]
  rw [set_disjoint _ b3MultiSet (bit 22) (by decide +kernel)]
  exact align_mask _ c3 (bit 22)

theorem a4_target_bit29_set (raw b3 : Word) :
    a4Target raw b3 &&& bit 29 = bit 29 := by
  unfold a4Target
  rw [clear_disjoint _ shield (bit 29) (by decide +kernel)]
  rw [clear_disjoint _ (bit 16) (bit 29) (by decide +kernel)]
  rw [set_disjoint _ a4MultiSet (bit 29) (by decide +kernel)]
  rw [align_disjoint _ _ a4Aligned (bit 29) (by decide +kernel)]
  rw [clear_disjoint _ a4BaseClear (bit 29) (by decide +kernel)]
  exact set_mask raw (bit 29)

theorem a4_target_multi_set (raw b3 : Word) :
    a4Target raw b3 &&& a4MultiSet = a4MultiSet := by
  unfold a4Target
  rw [clear_disjoint _ shield a4MultiSet (by decide +kernel)]
  rw [clear_disjoint _ (bit 16) a4MultiSet (by decide +kernel)]
  exact set_mask _ a4MultiSet

theorem a4_target_base_cleared (raw b3 : Word) :
    a4Target raw b3 &&& a4BaseClear = 0 := by
  unfold a4Target
  rw [clear_disjoint _ shield a4BaseClear (by decide +kernel)]
  rw [clear_disjoint _ (bit 16) a4BaseClear (by decide +kernel)]
  rw [set_disjoint _ a4MultiSet a4BaseClear (by decide +kernel)]
  rw [align_disjoint _ _ a4Aligned a4BaseClear (by decide +kernel)]
  exact clear_mask (raw ||| bit 29) a4BaseClear

theorem a4_target_bit16_cleared (raw b3 : Word) :
    a4Target raw b3 &&& bit 16 = 0 := by
  unfold a4Target
  rw [clear_disjoint _ shield (bit 16) (by decide +kernel)]
  exact clear_mask _ (bit 16)

theorem a4_target_shield_cleared (raw b3 : Word) :
    a4Target raw b3 &&& shield = 0 := by
  unfold a4Target
  exact clear_mask _ shield

theorem a4_target_aligned (raw b3 : Word) :
    a4Target raw b3 &&& a4Aligned = b3 &&& a4Aligned := by
  unfold a4Target
  rw [clear_disjoint _ shield a4Aligned (by decide +kernel)]
  rw [clear_disjoint _ (bit 16) a4Aligned (by decide +kernel)]
  rw [set_disjoint _ a4MultiSet a4Aligned (by decide +kernel)]
  exact align_mask _ b3 a4Aligned

def afterC3 (block : Block) : Block :=
  forceFirstRoundStep Cryptopals.MD4.initial block ⟨10, by decide⟩
    (c3Target (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[1])

def afterB3 (block : Block) : Block :=
  let prior := afterC3 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨11, by decide⟩
    (b3Target (firstRoundPrefix Cryptopals.MD4.initial prior 12)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 11)[1])

def afterA4 (block : Block) : Block :=
  let prior := afterB3 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨12, by decide⟩
    (a4Target (firstRoundPrefix Cryptopals.MD4.initial prior 13)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 12)[1])

def firstThirteen (block : Block) : Block :=
  afterA4 (Cryptopals.MD4FirstMiddle55.firstTen block)

theorem after_c3_forces_target (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterC3 block) 11)[1] =
      c3Target (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
        (firstRoundPrefix Cryptopals.MD4.initial block 10)[1] := by
  unfold afterC3
  exact force_first_round_step_forces_output
    Cryptopals.MD4.initial block ⟨10, by decide⟩ _

theorem after_b3_forces_target (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterB3 block) 12)[1] =
      b3Target (firstRoundPrefix Cryptopals.MD4.initial (afterC3 block) 12)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (afterC3 block) 11)[1] := by
  unfold afterB3
  exact force_first_round_step_forces_output
    Cryptopals.MD4.initial (afterC3 block) ⟨11, by decide⟩ _

theorem after_a4_forces_target (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterA4 block) 13)[1] =
      a4Target (firstRoundPrefix Cryptopals.MD4.initial (afterB3 block) 13)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (afterB3 block) 12)[1] := by
  unfold afterA4
  exact force_first_round_step_forces_output
    Cryptopals.MD4.initial (afterB3 block) ⟨12, by decide⟩ _

theorem after_b3_preserves_c3 (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (afterB3 block) 11 =
      firstRoundPrefix Cryptopals.MD4.initial (afterC3 block) 11 := by
  unfold afterB3
  exact force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial (afterC3 block) ⟨11, by decide⟩ _ 11 (by decide)

theorem after_a4_preserves_b3 (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (afterA4 block) 12 =
      firstRoundPrefix Cryptopals.MD4.initial (afterB3 block) 12 := by
  unfold afterA4
  exact force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial (afterB3 block) ⟨12, by decide⟩ _ 12 (by decide)

theorem after_a4_preserves_c3 (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (afterA4 block) 11 =
      firstRoundPrefix Cryptopals.MD4.initial (afterC3 block) 11 := by
  unfold afterA4
  rw [force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial (afterB3 block) ⟨12, by decide⟩ _ 11
      (by decide)]
  exact after_b3_preserves_c3 block

theorem first_thirteen_preserves_first_ten (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) 10 =
      firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4FirstMiddle55.firstTen block) 10 := by
  unfold firstThirteen afterA4 afterB3 afterC3
  rw [force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨12, by decide⟩ _ 10 (by decide)]
  rw [force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨11, by decide⟩ _ 10 (by decide)]
  exact force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨10, by decide⟩ _ 10 (by decide)

theorem first_thirteen_preserves_low_guard (block : Block)
    (bitIndex : BitVec 5)
    (position : bitIndex = 9#5 ∨ bitIndex = 10#5) :
    Cryptopals.MD4C5LowLoop55.guards (firstThirteen block) bitIndex := by
  unfold firstThirteen afterA4 afterB3 afterC3
  exact later_force_preserves_low_guard _ ⟨12, by decide⟩ (by decide) _
    bitIndex (later_force_preserves_low_guard _ ⟨11, by decide⟩
      (by decide) _ bitIndex
      (later_force_preserves_low_guard _ ⟨10, by decide⟩
        (by decide) _ bitIndex
        (Cryptopals.MD4FirstMiddle55.first_ten_preserves_low_guard
          block bitIndex position)))

theorem first_thirteen_preserves_d5_prepared (block : Block) :
    Cryptopals.MD4A5Selector55.preparedForD5 (firstThirteen block) := by
  unfold firstThirteen afterA4 afterB3 afterC3
  exact later_force_preserves_d5_prepared _ ⟨12, by decide⟩
    (by decide) _
    (later_force_preserves_d5_prepared _ ⟨11, by decide⟩
      (by decide) _
      (later_force_preserves_d5_prepared _ ⟨10, by decide⟩
        (by decide) _
        (Cryptopals.MD4FirstMiddle55.first_ten_preserves_d5_prepared
          block)))

theorem first_thirteen_c3_path (block : Block) :
    let c3 := (firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) 11)[1]
    let d3 := (firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) 10)[1]
    c3 &&& c3Required = c3Required ∧
      c3 &&& c3BaseClear = 0 ∧
      c3 &&& c3MultiClear = 0 ∧
      c3 &&& bit 31 = d3 &&& bit 31 ∧
      c3 &&& shield = d3 &&& shield := by
  let earlier := Cryptopals.MD4FirstMiddle55.firstTen block
  have output : (firstRoundPrefix Cryptopals.MD4.initial
      (firstThirteen block) 11)[1] =
      c3Target (firstRoundPrefix Cryptopals.MD4.initial earlier 11)[1]
        (firstRoundPrefix Cryptopals.MD4.initial earlier 10)[1] := by
    unfold firstThirteen
    rw [after_a4_preserves_c3]
    exact after_c3_forces_target earlier
  have d3Same := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (first_thirteen_preserves_first_ten block)
  dsimp only
  rw [output, d3Same]
  exact ⟨c3_target_required _ _, c3_target_base_cleared _ _,
    c3_target_multi_cleared _ _, c3_target_aligned_high _ _,
    c3_target_aligned_shield _ _⟩

theorem first_thirteen_b3_path (block : Block) :
    let b3 := (firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) 12)[1]
    let c3 := (firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) 11)[1]
    b3 &&& b3BaseSet = b3BaseSet ∧
      b3 &&& b3MultiSet = b3MultiSet ∧
      b3 &&& b3BaseClear = 0 ∧
      b3 &&& bit 16 = 0 ∧
      b3 &&& bit 22 = c3 &&& bit 22 := by
  let earlier := Cryptopals.MD4FirstMiddle55.firstTen block
  have output : (firstRoundPrefix Cryptopals.MD4.initial
      (firstThirteen block) 12)[1] =
      b3Target (firstRoundPrefix Cryptopals.MD4.initial
        (afterC3 earlier) 12)[1]
        (firstRoundPrefix Cryptopals.MD4.initial
          (afterC3 earlier) 11)[1] := by
    unfold firstThirteen
    rw [after_a4_preserves_b3]
    exact after_b3_forces_target earlier
  have c3Same := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (after_a4_preserves_c3 earlier)
  dsimp only
  rw [output]
  rw [show (firstRoundPrefix Cryptopals.MD4.initial
      (firstThirteen block) 11)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial (afterC3 earlier) 11)[1] by
    exact c3Same]
  exact ⟨b3_target_base_set _ _, b3_target_multi_set _ _,
    b3_target_base_cleared _ _, b3_target_bit16_cleared _ _,
    b3_target_aligned _ _⟩

theorem first_thirteen_a4_path (block : Block) :
    let a4 := (firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) 13)[1]
    let b3 := (firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) 12)[1]
    a4 &&& bit 29 = bit 29 ∧
      a4 &&& a4MultiSet = a4MultiSet ∧
      a4 &&& a4BaseClear = 0 ∧
      a4 &&& bit 16 = 0 ∧
      a4 &&& shield = 0 ∧
      a4 &&& a4Aligned = b3 &&& a4Aligned := by
  let earlier := Cryptopals.MD4FirstMiddle55.firstTen block
  have output : (firstRoundPrefix Cryptopals.MD4.initial
      (firstThirteen block) 13)[1] =
      a4Target (firstRoundPrefix Cryptopals.MD4.initial
        (afterB3 earlier) 13)[1]
        (firstRoundPrefix Cryptopals.MD4.initial
          (afterB3 earlier) 12)[1] := by
    exact after_a4_forces_target earlier
  have b3Same := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (after_a4_preserves_b3 earlier)
  dsimp only
  rw [output]
  rw [show (firstRoundPrefix Cryptopals.MD4.initial
      (firstThirteen block) 12)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial (afterB3 earlier) 12)[1] by
    exact b3Same]
  exact ⟨a4_target_bit29_set _ _, a4_target_multi_set _ _,
    a4_target_base_cleared _ _, a4_target_bit16_cleared _ _,
    a4_target_shield_cleared _ _, a4_target_aligned _ _⟩

/-- All sixteen source-shaped first-round target writes, in their actual
    dependency order: a1–b2, a3–a4, then d4–b4. -/
def firstRoundSource (block : Block) : Block :=
  Cryptopals.MD4FirstM14Guards55.preparedM14 (firstThirteen block)

theorem first_round_source_keeps_prefix13 (block : Block) (count : Nat)
    (within : count ≤ 13) :
    firstRoundPrefix Cryptopals.MD4.initial (firstRoundSource block) count =
      firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) count := by
  let prior := firstThirteen block
  calc
    _ = firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4FirstM14Guards55.afterC4 prior) count := by
      unfold firstRoundSource Cryptopals.MD4FirstM14Guards55.preparedM14
      exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
        (Cryptopals.MD4FirstM14Guards55.afterC4 prior)
        ⟨15, by decide⟩ _ count (by simpa using (show count ≤ 15 by omega))
    _ = firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4FirstM14Guards55.afterD4 prior) count := by
      unfold Cryptopals.MD4FirstM14Guards55.afterC4
      exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
        (Cryptopals.MD4FirstM14Guards55.afterD4 prior)
        ⟨14, by decide⟩ _ count (by simpa using (show count ≤ 14 by omega))
    _ = firstRoundPrefix Cryptopals.MD4.initial prior count := by
      unfold Cryptopals.MD4FirstM14Guards55.afterD4
      exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
        prior ⟨13, by decide⟩ _ count within

set_option maxRecDepth 4096 in
set_option maxHeartbeats 200000 in
/-- The exact sixteen-write source establishes all three sufficient
    conditions for Naito's 19-bit free-mask repair. -/
theorem full_first_round_naito_free_shields (block : Block) :
    let final := firstRoundSource block
    shield &&& (firstRoundPrefix Cryptopals.MD4.initial final 11)[1] =
      shield &&& (firstRoundPrefix Cryptopals.MD4.initial final 11)[2] ∧
    shield &&& (firstRoundPrefix Cryptopals.MD4.initial final 13)[1] = 0 ∧
    shield &&& (firstRoundPrefix Cryptopals.MD4.initial final 14)[1] =
      shield := by
  dsimp only
  have c3 := first_thirteen_c3_path block
  have a4 := first_thirteen_a4_path block
  dsimp only at c3 a4
  have shiftD3 :
      (firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) 11)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) 10)[1] := by
    rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift]
    simp [Cryptopals.MD4StateShift55.shiftState]
  rw [first_round_source_keeps_prefix13 block 11 (by decide),
    first_round_source_keeps_prefix13 block 13 (by decide)]
  exact ⟨by rw [shiftD3]; simpa only [BitVec.and_comm] using c3.2.2.2.2,
    by simpa only [BitVec.and_comm] using a4.2.2.2.2.1,
    by simpa only [shield, firstRoundSource, BitVec.and_comm] using
      Cryptopals.MD4FirstM14Guards55.prepared_m14_d4_shield
        (firstThirteen block)⟩

theorem full_first_round_guards (block : Block) :
    Cryptopals.MD4A5Selector55.preparedForD5 (firstRoundSource block) ∧
      Cryptopals.MD4C5LowLoop55.guards (firstRoundSource block) (9#5) ∧
      Cryptopals.MD4C5LowLoop55.guards (firstRoundSource block) (10#5) ∧
      Cryptopals.MD4FirstM14Guards55.selectorCore
        (firstRoundSource block) := by
  let prior := firstThirteen block
  exact ⟨
    Cryptopals.MD4FirstM14Guards55.prepared_m14_preserves_d5_prepared
      prior (first_thirteen_preserves_d5_prepared block),
    Cryptopals.MD4FirstM14Guards55.prepared_m14_preserves_low_guard
      prior (9#5) (first_thirteen_preserves_low_guard block (9#5)
        (Or.inl rfl)),
    Cryptopals.MD4FirstM14Guards55.prepared_m14_preserves_low_guard
      prior (10#5) (first_thirteen_preserves_low_guard block (10#5)
        (Or.inr rfl)),
    Cryptopals.MD4FirstM14Guards55.prepared_m14_selector_core prior⟩

/-- The source-shaped first round now has no placeholder m8–m12 target
    functions. The exact seven-position a5 loop, complete d5 loop and checked
    c5 stage establish the five c5 conditions while preserving d5. -/
theorem exact_first_round_then_a5_d5_c5 (block : Block) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      Cryptopals.MD4C5LowTo28.d5Targets final := by
  let first := firstRoundSource block
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5
  obtain ⟨d5Ready, low25, low26, firstCore⟩ :=
    full_first_round_guards block
  have prepared : Cryptopals.MD4A5Selector55.preparedForD5 afterA5 :=
    Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first d5Ready
  have postCore : Cryptopals.MD4FirstM14Guards55.selectorCore afterD5 :=
    Cryptopals.MD4FirstM14Guards55.d5_loop_preserves_selector_core
      afterA5 prepared.1
      (Cryptopals.MD4A5FullLoop55.run_a5_preserves_selector_core
        first firstCore)
  have a5Matches : Cryptopals.MD4C5Bit32Correction55.a5Word afterD5 &&&
      Cryptopals.MD4FirstM14Guards55.selectorMask =
      Cryptopals.MD4C5Bit32Correction55.b4Word afterD5 &&&
        Cryptopals.MD4FirstM14Guards55.selectorMask :=
    Cryptopals.MD4A5FullLoop55.d5_after_a5_matches_b4_selector
      first prepared.1
  obtain ⟨ready28, shields31⟩ :=
    Cryptopals.MD4FirstM14Guards55.m14_guards_of_selector_core
      afterD5 postCore a5Matches
  exact Cryptopals.MD4C5LowTo28.complete_d5_then_c5_from_initial_low_guards
    afterA5 prepared.1
    (Cryptopals.MD4A5FullLoop55.run_a5_preserves_low_guard
      first (9#5) low25)
    (Cryptopals.MD4A5FullLoop55.run_a5_preserves_low_guard
      first (10#5) low26)
    ready28 shields31

end Cryptopals.MD4FirstMiddleTail55
