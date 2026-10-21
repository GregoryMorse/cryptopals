import MD4FirstMiddleTail55
import MD4B5M10Bit28Correction55
import MD4B5M11Production55

set_option autoImplicit false

namespace Cryptopals.MD4B5FirstRoundBridge55

open Cryptopals.MD4TargetBits55
open Cryptopals.MD4FirstMiddle55
open Cryptopals.MD4FirstMiddleTail55
open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private theorem project (word large small : Word)
    (subset : large &&& small = small) :
    (word &&& large) &&& small = word &&& small := by
  rw [BitVec.and_assoc, subset]

private theorem set_mask (word mask : Word) :
    (word ||| mask) &&& mask = mask := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases word.getLsbD index <;> cases mask.getLsbD index <;> rfl

private theorem shift_get2 (state : Cryptopals.MD4.State)
    (output : Word) :
    (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by
  rfl

private theorem shift_get0 (state : Cryptopals.MD4.State)
    (output : Word) :
    (Cryptopals.MD4StateShift55.shiftState state output)[0] = state[3] := by
  rfl

private theorem shift_get1 (state : Cryptopals.MD4.State)
    (output : Word) :
    (Cryptopals.MD4StateShift55.shiftState state output)[1] = output := by
  rfl

private theorem shift_get3 (state : Cryptopals.MD4.State)
    (output : Word) :
    (Cryptopals.MD4StateShift55.shiftState state output)[3] = state[2] := by
  rfl

/-- The source's three correction branches use exactly the selector bits
    forced by the a3–d4 target writes. -/
theorem d3_selector_bits (raw a3 : Word) :
    d3Target raw a3 &&& bit 15 = a3 &&& bit 15 ∧
      d3Target raw a3 &&& bit 18 = a3 &&& bit 18 ∧
      d3Target raw a3 &&& bit 16 = 0 := by
  have aligned := d3_target_aligned_multi raw a3
  have cleared := d3_target_cleared raw a3
  constructor
  · have subset : d3AlignedMulti &&& bit 15 = bit 15 := by decide +kernel
    calc
      d3Target raw a3 &&& bit 15 =
          (d3Target raw a3 &&& d3AlignedMulti) &&& bit 15 :=
        (project _ _ _ subset).symm
      _ = (a3 &&& d3AlignedMulti) &&& bit 15 := by rw [aligned]
      _ = a3 &&& bit 15 := project _ _ _ subset
  constructor
  · have subset : d3AlignedMulti &&& bit 18 = bit 18 := by decide +kernel
    calc
      d3Target raw a3 &&& bit 18 =
          (d3Target raw a3 &&& d3AlignedMulti) &&& bit 18 :=
        (project _ _ _ subset).symm
      _ = (a3 &&& d3AlignedMulti) &&& bit 18 := by rw [aligned]
      _ = a3 &&& bit 18 := project _ _ _ subset
  · have subset : d3Cleared &&& bit 16 = bit 16 := by decide +kernel
    calc
      d3Target raw a3 &&& bit 16 =
          (d3Target raw a3 &&& d3Cleared) &&& bit 16 :=
        (project _ _ _ subset).symm
      _ = 0 := by rw [cleared]; rfl

theorem c3_selector_bits (raw d3 : Word) :
    c3Target raw d3 &&& bit 15 = 0 ∧
      c3Target raw d3 &&& bit 16 = bit 16 ∧
      c3Target raw d3 &&& bit 18 = 0 := by
  have cleared := c3_target_multi_cleared raw d3
  have required := c3_target_required raw d3
  constructor
  · have subset : c3MultiClear &&& bit 15 = bit 15 := by decide +kernel
    calc
      c3Target raw d3 &&& bit 15 =
          (c3Target raw d3 &&& c3MultiClear) &&& bit 15 :=
        (project _ _ _ subset).symm
      _ = 0 := by rw [cleared]; rfl
  constructor
  · have subset : c3Required &&& bit 16 = bit 16 := by decide +kernel
    calc
      c3Target raw d3 &&& bit 16 =
          (c3Target raw d3 &&& c3Required) &&& bit 16 :=
        (project _ _ _ subset).symm
      _ = bit 16 := by rw [required, subset]
  · have subset : c3MultiClear &&& bit 18 = bit 18 := by decide +kernel
    calc
      c3Target raw d3 &&& bit 18 =
          (c3Target raw d3 &&& c3MultiClear) &&& bit 18 :=
        (project _ _ _ subset).symm
      _ = 0 := by rw [cleared]; rfl

theorem b3_selector_bits (raw c3 : Word) :
    b3Target raw c3 &&& bit 15 = bit 15 ∧
      b3Target raw c3 &&& bit 16 = 0 ∧
      b3Target raw c3 &&& bit 18 = bit 18 := by
  have set := b3_target_multi_set raw c3
  have cleared := b3_target_bit16_cleared raw c3
  constructor
  · have subset : b3MultiSet &&& bit 15 = bit 15 := by decide +kernel
    calc
      b3Target raw c3 &&& bit 15 =
          (b3Target raw c3 &&& b3MultiSet) &&& bit 15 :=
        (project _ _ _ subset).symm
      _ = bit 15 := by rw [set, subset]
  exact ⟨cleared, by
    have subset : b3MultiSet &&& bit 18 = bit 18 := by decide +kernel
    calc
      b3Target raw c3 &&& bit 18 =
          (b3Target raw c3 &&& b3MultiSet) &&& bit 18 :=
        (project _ _ _ subset).symm
      _ = bit 18 := by rw [set, subset]⟩

theorem a4_selector_bits (raw b3 : Word) :
    a4Target raw b3 &&& bit 15 = bit 15 ∧
      a4Target raw b3 &&& bit 16 = 0 ∧
      a4Target raw b3 &&& bit 18 = bit 18 := by
  have set := a4_target_multi_set raw b3
  have cleared := a4_target_bit16_cleared raw b3
  constructor
  · have subset : a4MultiSet &&& bit 15 = bit 15 := by decide +kernel
    calc
      a4Target raw b3 &&& bit 15 =
          (a4Target raw b3 &&& a4MultiSet) &&& bit 15 :=
        (project _ _ _ subset).symm
      _ = bit 15 := by rw [set, subset]
  exact ⟨cleared, by
    have subset : a4MultiSet &&& bit 18 = bit 18 := by decide +kernel
    calc
      a4Target raw b3 &&& bit 18 =
          (a4Target raw b3 &&& a4MultiSet) &&& bit 18 :=
        (project _ _ _ subset).symm
      _ = bit 18 := by rw [set, subset]⟩

theorem d4_selector_bit16 (raw a4 : Word) :
    Cryptopals.MD4FirstM14Guards55.d4Target raw a4 &&& bit 16 = bit 16 := by
  unfold Cryptopals.MD4FirstM14Guards55.d4Target
  rw [set_disjoint _ Cryptopals.MD4FirstM14Guards55.d4ForcedOnes
    (bit 16) (by decide +kernel)]
  exact set_mask _ _

private theorem source_keeps_prefix (block : Block) (count : Nat)
    (bound : count ≤ 13) :
    firstRoundPrefix Cryptopals.MD4.initial (firstRoundSource block) count =
      firstRoundPrefix Cryptopals.MD4.initial (firstThirteen block) count := by
  unfold firstRoundSource Cryptopals.MD4FirstM14Guards55.preparedM14
    Cryptopals.MD4FirstM14Guards55.afterC4
    Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_first_round_step_preserves_prefix _ _ ⟨15, by decide⟩ _
    count (by simpa using Nat.le_trans bound (by decide : 13 ≤ 15))]
  rw [force_first_round_step_preserves_prefix _ _ ⟨14, by decide⟩ _
    count (by simpa using Nat.le_trans bound (by decide : 13 ≤ 14))]
  exact force_first_round_step_preserves_prefix _ _ ⟨13, by decide⟩ _
    count bound

theorem source_c3_selector_bits (block : Block) :
    let c3 := (firstRoundPrefix Cryptopals.MD4.initial
      (firstRoundSource block) 11)[1]
    c3 &&& bit 15 = 0 ∧ c3 &&& bit 16 = bit 16 ∧
      c3 &&& bit 18 = 0 := by
  obtain ⟨required, _, cleared, _, _⟩ := first_thirteen_c3_path block
  dsimp only at required cleared ⊢
  rw [source_keeps_prefix block 11 (by decide)]
  constructor
  · have subset : c3MultiClear &&& bit 15 = bit 15 := by decide +kernel
    calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (firstThirteen block) 11)[1] &&& c3MultiClear) &&& bit 15 :=
        (project _ _ _ subset).symm
      _ = 0 := by rw [cleared]; rfl
  constructor
  · have subset : c3Required &&& bit 16 = bit 16 := by decide +kernel
    calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (firstThirteen block) 11)[1] &&& c3Required) &&& bit 16 :=
        (project _ _ _ subset).symm
      _ = bit 16 := by rw [required, subset]
  · have subset : c3MultiClear &&& bit 18 = bit 18 := by decide +kernel
    calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (firstThirteen block) 11)[1] &&& c3MultiClear) &&& bit 18 :=
        (project _ _ _ subset).symm
      _ = 0 := by rw [cleared]; rfl

theorem source_b3_selector_bits (block : Block) :
    let b3 := (firstRoundPrefix Cryptopals.MD4.initial
      (firstRoundSource block) 12)[1]
    b3 &&& bit 15 = bit 15 ∧ b3 &&& bit 16 = 0 ∧
      b3 &&& bit 18 = bit 18 := by
  obtain ⟨_, set, _, cleared, _⟩ := first_thirteen_b3_path block
  dsimp only at set cleared ⊢
  rw [source_keeps_prefix block 12 (by decide)]
  constructor
  · have subset : b3MultiSet &&& bit 15 = bit 15 := by decide +kernel
    calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (firstThirteen block) 12)[1] &&& b3MultiSet) &&& bit 15 :=
        (project _ _ _ subset).symm
      _ = bit 15 := by rw [set, subset]
  exact ⟨cleared, by
    have subset : b3MultiSet &&& bit 18 = bit 18 := by decide +kernel
    calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (firstThirteen block) 12)[1] &&& b3MultiSet) &&& bit 18 :=
        (project _ _ _ subset).symm
      _ = bit 18 := by rw [set, subset]⟩

theorem source_a4_selector_bits (block : Block) :
    let a4 := (firstRoundPrefix Cryptopals.MD4.initial
      (firstRoundSource block) 13)[1]
    a4 &&& bit 15 = bit 15 ∧ a4 &&& bit 16 = 0 ∧
      a4 &&& bit 18 = bit 18 := by
  obtain ⟨_, set, _, cleared, _, _⟩ := first_thirteen_a4_path block
  dsimp only at set cleared ⊢
  rw [source_keeps_prefix block 13 (by decide)]
  constructor
  · have subset : a4MultiSet &&& bit 15 = bit 15 := by decide +kernel
    calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (firstThirteen block) 13)[1] &&& a4MultiSet) &&& bit 15 :=
        (project _ _ _ subset).symm
      _ = bit 15 := by rw [set, subset]
  exact ⟨cleared, by
    have subset : a4MultiSet &&& bit 18 = bit 18 := by decide +kernel
    calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (firstThirteen block) 13)[1] &&& a4MultiSet) &&& bit 18 :=
        (project _ _ _ subset).symm
      _ = bit 18 := by rw [set, subset]⟩

theorem source_d3_selector_bits (block : Block) :
    let prior := firstRoundPrefix Cryptopals.MD4.initial
      (firstRoundSource block) 10
    prior[1] &&& bit 15 = prior[2] &&& bit 15 ∧
      prior[1] &&& bit 16 = 0 ∧
      prior[1] &&& bit 18 = prior[2] &&& bit 18 := by
  obtain ⟨_, cleared, _, aligned⟩ := first_ten_d3_path block
  dsimp only at cleared aligned ⊢
  rw [source_keeps_prefix block 10 (by decide),
    first_thirteen_preserves_first_ten]
  have shift : (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 10)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4FirstMiddle55.firstTen block) 9)[1] := by
    have h := congrArg (fun state : Cryptopals.MD4.State => state[2])
      (Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial
        (Cryptopals.MD4FirstMiddle55.firstTen block) 9)
    simpa only [shift_get2] using h
  have selected15 : d3AlignedMulti &&& bit 15 = bit 15 := by decide +kernel
  have selected18 : d3AlignedMulti &&& bit 18 = bit 18 := by decide +kernel
  have selected16 : d3Cleared &&& bit 16 = bit 16 := by decide +kernel
  constructor
  · calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4FirstMiddle55.firstTen block) 10)[1] &&&
            d3AlignedMulti) &&& bit 15 := (project _ _ _ selected15).symm
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4FirstMiddle55.firstTen block) 9)[1] &&&
            d3AlignedMulti) &&& bit 15 := by rw [aligned]
      _ = (firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4FirstMiddle55.firstTen block) 10)[2] &&&
            bit 15 := by rw [project _ _ _ selected15, shift]
  constructor
  · calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4FirstMiddle55.firstTen block) 10)[1] &&&
            d3Cleared) &&& bit 16 := (project _ _ _ selected16).symm
      _ = 0 := by rw [cleared]; rfl
  · calc
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4FirstMiddle55.firstTen block) 10)[1] &&&
            d3AlignedMulti) &&& bit 18 := (project _ _ _ selected18).symm
      _ = ((firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4FirstMiddle55.firstTen block) 9)[1] &&&
            d3AlignedMulti) &&& bit 18 := by rw [aligned]
      _ = (firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4FirstMiddle55.firstTen block) 10)[2] &&&
            bit 18 := by rw [project _ _ _ selected18, shift]

theorem source_d4_selector_bit16 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (firstRoundSource block) 14)[1] &&& bit 16 = bit 16 := by
  have output : (firstRoundPrefix Cryptopals.MD4.initial
      (firstRoundSource block) 14)[1] =
      Cryptopals.MD4FirstM14Guards55.d4Target
        (firstRoundPrefix Cryptopals.MD4.initial
          (firstThirteen block) 14)[1]
        (firstRoundPrefix Cryptopals.MD4.initial
          (firstThirteen block) 13)[1] := by
    unfold firstRoundSource Cryptopals.MD4FirstM14Guards55.preparedM14
      Cryptopals.MD4FirstM14Guards55.afterC4
      Cryptopals.MD4FirstM14Guards55.afterD4
    rw [force_first_round_step_preserves_prefix _ _ ⟨15, by decide⟩ _
      14 (by decide)]
    rw [force_first_round_step_preserves_prefix _ _ ⟨14, by decide⟩ _
      14 (by decide)]
    exact force_first_round_step_forces_output _ _ ⟨13, by decide⟩ _
  rw [output]
  exact d4_selector_bit16 _ _

theorem local_c3_trace (block : Block) :
    let prior := firstRoundPrefix Cryptopals.MD4.initial block 10
    Cryptopals.MD4B5M10Correction55.localC3
      prior[0] prior[1] prior[2] prior[3] block[10] =
        (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] := by
  dsimp only
  change Cryptopals.MD4B5M10Correction55.localC3
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[0]
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[2]
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[3] block[10] =
    (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 10) 0 10 block)[1]
  rw [first_round_step_output]
  simp only [first_round_read block 10 (by decide),
    show Cryptopals.MD4.shift 0 10 = 11 by decide]
  rfl

theorem local_b3_trace (block : Block) :
    let prior := firstRoundPrefix Cryptopals.MD4.initial block 10
    Cryptopals.MD4B5M10Correction55.localB3
      prior[0] prior[1] prior[2] prior[3] block[10] block[11] =
        (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] := by
  dsimp only
  have h := first_round_step_output
    (firstRoundPrefix Cryptopals.MD4.initial block 11) block 11
  change (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] = _ at h
  rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
    Cryptopals.MD4.initial block 10] at h
  simp only [shift_get0, shift_get1, shift_get2, shift_get3,
    first_round_read block 11 (by decide),
    show Cryptopals.MD4.shift 0 11 = 19 by decide] at h
  rw [← local_c3_trace block] at h
  exact h.symm

theorem local_a4_trace (block : Block) :
    let prior := firstRoundPrefix Cryptopals.MD4.initial block 10
    Cryptopals.MD4B5M10Correction55.localA4
      prior[0] prior[1] prior[2] prior[3]
      block[10] block[11] block[12] =
        (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] := by
  dsimp only
  have h := first_round_step_output
    (firstRoundPrefix Cryptopals.MD4.initial block 12) block 12
  change (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = _ at h
  rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
    Cryptopals.MD4.initial block 11,
    Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
      Cryptopals.MD4.initial block 10] at h
  simp only [shift_get0, shift_get1, shift_get2, shift_get3,
    first_round_read block 12 (by decide),
    show Cryptopals.MD4.shift 0 12 = 3 by decide] at h
  rw [← local_b3_trace block, ← local_c3_trace block] at h
  exact h.symm

theorem local_d4_trace (block : Block) :
    let prior := firstRoundPrefix Cryptopals.MD4.initial block 10
    Cryptopals.MD4B5M10Correction55.localD4
      prior[0] prior[1] prior[2] prior[3]
      block[10] block[11] block[12] block[13] =
        (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] := by
  dsimp only
  have h := first_round_step_output
    (firstRoundPrefix Cryptopals.MD4.initial block 13) block 13
  change (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] = _ at h
  rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
    Cryptopals.MD4.initial block 12,
    Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
      Cryptopals.MD4.initial block 11,
    Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
      Cryptopals.MD4.initial block 10] at h
  simp only [shift_get0, shift_get1, shift_get2, shift_get3,
    first_round_read block 13 (by decide),
    show Cryptopals.MD4.shift 0 13 = 7 by decide] at h
  rw [← local_a4_trace block, ← local_b3_trace block,
    ← local_c3_trace block] at h
  exact h.symm

/-- The bit-28 production correction's four guards follow from the exact
    source-shaped first-round target writes for every input block. -/
theorem source_m10_guards28 (block : Block) :
    Cryptopals.MD4B5M10Bit28Correction55.m10Guards28
      (firstRoundSource block) := by
  obtain ⟨c15, _, _⟩ := source_c3_selector_bits block
  obtain ⟨b15, _, _⟩ := source_b3_selector_bits block
  obtain ⟨a15, _, _⟩ := source_a4_selector_bits block
  obtain ⟨d15, _, _⟩ := source_d3_selector_bits block
  unfold Cryptopals.MD4B5M10Bit28Correction55.m10Guards28
  dsimp only
  rw [local_c3_trace, local_b3_trace, local_a4_trace]
  exact ⟨c15, d15, b15, a15⟩

/-- The bit-29 branch's five source checks are guaranteed immediately
    after the complete first-round target stage. -/
theorem source_m11_guards (block : Block) :
    Cryptopals.MD4B5M11Production55.m11Guards
      (firstRoundSource block) := by
  obtain ⟨_, c16, _⟩ := source_c3_selector_bits block
  obtain ⟨_, b16, _⟩ := source_b3_selector_bits block
  obtain ⟨_, a16, _⟩ := source_a4_selector_bits block
  obtain ⟨_, d16, _⟩ := source_d3_selector_bits block
  have d4 := source_d4_selector_bit16 block
  unfold Cryptopals.MD4B5M11Production55.m11Guards
  dsimp only
  rw [local_c3_trace, local_b3_trace, local_a4_trace, local_d4_trace]
  exact ⟨b16, c16, d16, a16, d4⟩

/-- The high-bit branch's four source checks are guaranteed immediately
    after the complete first-round target stage. -/
theorem source_m10_guards (block : Block) :
    Cryptopals.MD4B5M10Correction55.m10Guards
      (firstRoundSource block) := by
  obtain ⟨_, _, c18⟩ := source_c3_selector_bits block
  obtain ⟨_, _, b18⟩ := source_b3_selector_bits block
  obtain ⟨_, _, a18⟩ := source_a4_selector_bits block
  obtain ⟨_, _, d18⟩ := source_d3_selector_bits block
  unfold Cryptopals.MD4B5M10Correction55.m10Guards
  dsimp only
  rw [local_c3_trace, local_b3_trace, local_a4_trace]
  exact ⟨c18, d18, b18, a18⟩

/-- Each actual production correction is applicable to the source-shaped
    first round. Each rejoins all four registers after round one and flips
    its designated b5 bit. These are independent branch results; the
    later source-order correction loop needs a separate preservation proof. -/
theorem source_b5_correction_branches (block : Block) :
    let source := firstRoundSource block
    let corrected28 := Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 source
    let corrected29 := Cryptopals.MD4B5M11Production55.m11Correction source
    let corrected31 := Cryptopals.MD4B5M10Correction55.m10Correction source
    (firstRoundPrefix Cryptopals.MD4.initial corrected28 16 =
        firstRoundPrefix Cryptopals.MD4.initial source 16 ∧
      (Cryptopals.MD4SecondRound55.secondPrefix corrected28 4)[1].getLsbD 28 =
        !(Cryptopals.MD4SecondRound55.secondPrefix source 4)[1].getLsbD 28) ∧
    (firstRoundPrefix Cryptopals.MD4.initial corrected29 16 =
        firstRoundPrefix Cryptopals.MD4.initial source 16 ∧
      (Cryptopals.MD4SecondRound55.secondPrefix corrected29 4)[1].getLsbD 29 =
        !(Cryptopals.MD4SecondRound55.secondPrefix source 4)[1].getLsbD 29) ∧
    (firstRoundPrefix Cryptopals.MD4.initial corrected31 16 =
        firstRoundPrefix Cryptopals.MD4.initial source 16 ∧
      (Cryptopals.MD4SecondRound55.secondPrefix corrected31 4)[1].getLsbD 31 =
        !(Cryptopals.MD4SecondRound55.secondPrefix source 4)[1].getLsbD 31) := by
  dsimp only
  exact ⟨⟨Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_rejoins_first_round
      _ (source_m10_guards28 block),
    Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_flips_b5_bit28
      _ (source_m10_guards28 block)⟩,
    ⟨Cryptopals.MD4B5M11Production55.m11_correction_rejoins_first_round
      _ (source_m11_guards block),
    Cryptopals.MD4B5M11Production55.m11_correction_flips_b5_bit29
      _ (source_m11_guards block)⟩,
    ⟨Cryptopals.MD4B5M10Correction55.m10_correction_rejoins_first_round
      _ (source_m10_guards block),
    Cryptopals.MD4B5M10Correction55.m10_correction_flips_b5_high_bit
      _ (source_m10_guards block)⟩⟩

end Cryptopals.MD4B5FirstRoundBridge55
