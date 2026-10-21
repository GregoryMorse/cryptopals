import MD4D5M1Correction55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoPrefix55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4D5M1Correction55
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32

private def bit (index : Nat) : Word := (1 : Word) <<< index
private def lowB1Bits : Word := bit 0 ||| bit 1 ||| bit 3

/-- The first four target-word edits of the Python/C# Naito generator when
    both multi-step and Naito modes are enabled. Bit positions are zero-based. -/
def a1Target (raw b0 : Word) : Word :=
  let after7 := raw ^^^ ((raw &&& bit 6) ^^^ (b0 &&& bit 6))
  after7 ^^^ ((after7 &&& mask) ^^^ (b0 &&& mask))

def d1Target (raw a1 : Word) : Word :=
  let after7 := raw &&& ~~~(bit 6)
  let aligned := after7 ^^^ ((after7 &&& bit 7) ^^^ (a1 &&& bit 7) ^^^
    (after7 &&& bit 10) ^^^ (a1 &&& bit 10))
  aligned &&& ~~~mask

def c1Target (raw d1 : Word) : Word :=
  let set78 := raw ||| bit 6 ||| bit 7
  let clear11 := set78 &&& ~~~(bit 10)
  let match26 := clear11 ^^^ ((clear11 &&& bit 25) ^^^ (d1 &&& bit 25))
  match26 &&& ~~~mask

def b1Target (raw : Word) : Word :=
  let set7 := raw ||| bit 6
  let clear := set7 &&& ~~~(bit 7 ||| bit 10 ||| bit 25)
  (clear ||| lowB1Bits) &&& ~~~mask

def b1SourceTarget (raw : Word) : Word :=
  let set7 := raw ||| bit 6
  let clear := set7 &&& ~~~(bit 7 ||| bit 10 ||| bit 25)
  let clear14 := clear &&& ~~~mask
  clear14 ||| bit 0 ||| bit 1 ||| bit 3

private theorem align_mask (raw reference selected : Word) :
    (raw ^^^ ((raw &&& selected) ^^^ (reference &&& selected))) &&& selected =
      reference &&& selected := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_xor]
  cases raw.getLsbD index <;>
    cases reference.getLsbD index <;>
    cases selected.getLsbD index <;> decide

private theorem clear_mask (raw selected : Word) :
    (raw &&& ~~~selected) &&& selected = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_not]
  cases raw.getLsbD index <;>
    cases selected.getLsbD index <;> simp [within]

private theorem or_clear_commutes (raw extras selected : Word)
    (disjoint : extras &&& selected = 0) :
    (raw &&& ~~~selected) ||| extras =
      (raw ||| extras) &&& ~~~selected := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hz := congrArg (fun word : Word => word.getLsbD index) disjoint
  simp only [BitVec.getLsbD_and] at hz
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not]
  cases hr : raw.getLsbD index <;>
    cases he : extras.getLsbD index <;>
    cases hs : selected.getLsbD index <;> simp_all

/-- Moving the bit-14 clear after the final low-bit OR is equivalent to the
    source's original order, since the three low bits are disjoint from it. -/
theorem b1_target_matches_source (raw : Word) :
    b1Target raw = b1SourceTarget raw := by
  have disjoint : lowB1Bits &&& mask = 0 := by decide +kernel
  have reorder := or_clear_commutes
    ((raw ||| bit 6) &&& ~~~(bit 7 ||| bit 10 ||| bit 25))
    lowB1Bits mask disjoint
  simpa [b1Target, b1SourceTarget, lowB1Bits, BitVec.or_assoc] using reorder.symm

theorem a1_target_guard (raw b0 : Word) :
    a1Target raw b0 &&& mask = b0 &&& mask := by
  simpa [a1Target] using align_mask
    (raw ^^^ ((raw &&& bit 6) ^^^ (b0 &&& bit 6))) b0 mask

theorem a1_target_bit6 (raw b0 : Word) :
    (a1Target raw b0).getLsbD 6 = b0.getLsbD 6 := by
  simp [a1Target, bit]

theorem d1_target_early_bits (raw a1 : Word) :
    (d1Target raw a1).getLsbD 6 = false ∧
    (d1Target raw a1).getLsbD 7 = a1.getLsbD 7 ∧
    (d1Target raw a1).getLsbD 10 = a1.getLsbD 10 := by
  simp [d1Target, bit, mask]

theorem c1_target_early_bits (raw d1 : Word) :
    (c1Target raw d1).getLsbD 6 = true ∧
    (c1Target raw d1).getLsbD 7 = true ∧
    (c1Target raw d1).getLsbD 10 = false ∧
    (c1Target raw d1).getLsbD 25 = d1.getLsbD 25 := by
  simp [c1Target, bit, mask]

theorem b1_target_early_bits (raw : Word) :
    (b1Target raw).getLsbD 6 = true ∧
    (b1Target raw).getLsbD 7 = false ∧
    (b1Target raw).getLsbD 10 = false ∧
    (b1Target raw).getLsbD 25 = false := by
  simp [b1Target, bit, mask, lowB1Bits]

theorem d1_target_zero (raw a1 : Word) :
    d1Target raw a1 &&& mask = 0 := by
  unfold d1Target
  exact clear_mask _ mask

theorem c1_target_zero (raw d1 : Word) :
    c1Target raw d1 &&& mask = 0 := by
  unfold c1Target
  exact clear_mask _ mask

theorem b1_target_zero (raw : Word) :
    b1Target raw &&& mask = 0 := by
  unfold b1Target
  exact clear_mask _ mask

def afterA1 (block : Vector Word 16) : Vector Word 16 :=
  forceFirstRoundStep Cryptopals.MD4.initial block ⟨0, by decide⟩
    (a1Target (firstRoundPrefix Cryptopals.MD4.initial block 1)[1]
      Cryptopals.MD4.initial[1])

def afterD1 (block : Vector Word 16) : Vector Word 16 :=
  let prior := afterA1 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨1, by decide⟩
    (d1Target (firstRoundPrefix Cryptopals.MD4.initial prior 2)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 1)[1])

def afterC1 (block : Vector Word 16) : Vector Word 16 :=
  let prior := afterD1 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨2, by decide⟩
    (c1Target (firstRoundPrefix Cryptopals.MD4.initial prior 3)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 2)[1])

def preparedPrefix (block : Vector Word 16) : Vector Word 16 :=
  let prior := afterC1 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨3, by decide⟩
    (b1Target (firstRoundPrefix Cryptopals.MD4.initial prior 4)[1])

theorem after_a1_guard (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterA1 block) 1)[1] &&& mask =
      Cryptopals.MD4.initial[1] &&& mask := by
  unfold afterA1
  rw [force_first_round_step_forces_output]
  exact a1_target_guard
    (firstRoundPrefix Cryptopals.MD4.initial block 1)[1]
    Cryptopals.MD4.initial[1]

theorem after_d1_a1_guard (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterD1 block) 1)[1] &&& mask =
      Cryptopals.MD4.initial[1] &&& mask := by
  change (firstRoundPrefix Cryptopals.MD4.initial
    (forceFirstRoundStep Cryptopals.MD4.initial (afterA1 block)
      ⟨1, by decide⟩
      (d1Target (firstRoundPrefix Cryptopals.MD4.initial (afterA1 block) 2)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (afterA1 block) 1)[1])) 1)[1]
      &&& mask = _
  rw [force_first_round_step_preserves_prefix _ _ _ _ 1 (by decide)]
  exact after_a1_guard block

theorem after_d1_zero (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterD1 block) 2)[1] &&& mask = 0 := by
  unfold afterD1
  dsimp only
  rw [force_first_round_step_forces_output]
  exact d1_target_zero _ _

theorem after_c1_a1_guard (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterC1 block) 1)[1] &&& mask =
      Cryptopals.MD4.initial[1] &&& mask := by
  unfold afterC1
  dsimp only
  rw [force_first_round_step_preserves_prefix _ _ _ _ 1 (by decide)]
  exact after_d1_a1_guard block

theorem after_c1_d1_zero (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterC1 block) 2)[1] &&& mask = 0 := by
  unfold afterC1
  dsimp only
  rw [force_first_round_step_preserves_prefix _ _ _ _ 2 (by decide)]
  exact after_d1_zero block

theorem after_c1_zero (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (afterC1 block) 3)[1] &&& mask = 0 := by
  unfold afterC1
  dsimp only
  rw [force_first_round_step_forces_output]
  exact c1_target_zero _ _

theorem prepared_prefix_guards (block : Vector Word 16) :
    selectorGuards (preparedPrefix block) := by
  unfold selectorGuards
  constructor
  · unfold preparedPrefix
    dsimp only
    rw [force_first_round_step_preserves_prefix _ _ _ _ 1 (by decide)]
    exact after_c1_a1_guard block
  constructor
  · unfold preparedPrefix
    dsimp only
    rw [force_first_round_step_preserves_prefix _ _ _ _ 3 (by decide)]
    exact after_c1_zero block
  · unfold preparedPrefix
    dsimp only
    rw [force_first_round_step_forces_output]
    exact b1_target_zero _

theorem prepared_prefix_d1_zero (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 2)[1] &&&
      mask = 0 := by
  unfold preparedPrefix
  dsimp only
  rw [force_first_round_step_preserves_prefix _ _ _ _ 2 (by decide)]
  exact after_c1_d1_zero block

/-- The later three forced writes cannot change the source's a1 output. -/
theorem prepared_prefix_a1_output (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 1)[1] =
      a1Target (firstRoundPrefix Cryptopals.MD4.initial block 1)[1]
        Cryptopals.MD4.initial[1] := by
  unfold preparedPrefix afterC1 afterD1
  rw [force_first_round_step_preserves_prefix _ _ _ _ 1 (by decide)]
  rw [force_first_round_step_preserves_prefix _ _ _ _ 1 (by decide)]
  rw [force_first_round_step_preserves_prefix _ _ _ _ 1 (by decide)]
  exact force_first_round_step_forces_output
    Cryptopals.MD4.initial block ⟨0, by decide⟩ _

theorem prepared_prefix_keeps_a1 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 1 =
      firstRoundPrefix Cryptopals.MD4.initial (afterA1 block) 1 := by
  unfold preparedPrefix afterC1 afterD1
  rw [force_first_round_step_preserves_prefix _ _ _ _ 1 (by decide)]
  rw [force_first_round_step_preserves_prefix _ _ _ _ 1 (by decide)]
  rw [force_first_round_step_preserves_prefix _ _ _ _ 1 (by decide)]

theorem prepared_prefix_keeps_d1 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 2 =
      firstRoundPrefix Cryptopals.MD4.initial (afterD1 block) 2 := by
  unfold preparedPrefix afterC1
  rw [force_first_round_step_preserves_prefix _ _ _ _ 2 (by decide)]
  rw [force_first_round_step_preserves_prefix _ _ _ _ 2 (by decide)]

theorem prepared_prefix_keeps_c1 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 3 =
      firstRoundPrefix Cryptopals.MD4.initial (afterC1 block) 3 := by
  unfold preparedPrefix
  rw [force_first_round_step_preserves_prefix _ _ _ _ 3 (by decide)]

theorem prepared_prefix_d1_output (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 2)[1] =
      d1Target (firstRoundPrefix Cryptopals.MD4.initial (afterA1 block) 2)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 1)[1] := by
  rw [prepared_prefix_keeps_d1, prepared_prefix_keeps_a1]
  unfold afterD1
  rw [force_first_round_step_forces_output]

theorem prepared_prefix_c1_output (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 3)[1] =
      c1Target (firstRoundPrefix Cryptopals.MD4.initial (afterD1 block) 3)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 2)[1] := by
  rw [prepared_prefix_keeps_c1, prepared_prefix_keeps_d1]
  unfold afterC1
  rw [force_first_round_step_forces_output]

theorem prepared_prefix_b1_output (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 4)[1] =
      b1Target (firstRoundPrefix Cryptopals.MD4.initial (afterC1 block) 4)[1] := by
  unfold preparedPrefix
  rw [force_first_round_step_forces_output]

/-- Each later source update rewrites only its own message word. Once the
    first four outputs have been forced, words m4 through m15 cannot change
    the three selector guards or the prepared d1 sign bit. -/
theorem later_first_round_word_preserves_guards
    (block : Vector Word 16) (step : Fin 16) (later : 4 ≤ step.val)
    (newWord : Word) (guards : selectorGuards block) :
    selectorGuards (rewriteWord block ⟨0, by decide⟩ step newWord) := by
  rcases guards with ⟨a1Guard, c1Guard, b1Guard⟩
  unfold selectorGuards
  rw [prefix_rewrite_preserves_before _ _ step newWord 1 (by omega),
    prefix_rewrite_preserves_before _ _ step newWord 3 (by omega),
    prefix_rewrite_preserves_before _ _ step newWord 4 (by omega)]
  exact ⟨a1Guard, c1Guard, b1Guard⟩

theorem later_first_round_word_preserves_d1_zero
    (block : Vector Word 16) (step : Fin 16) (later : 4 ≤ step.val)
    (newWord : Word)
    (zero : (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] &&& mask = 0) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (rewriteWord block ⟨0, by decide⟩ step newWord) 2)[1] &&& mask = 0 := by
  rw [prefix_rewrite_preserves_before _ _ step newWord 2 (by omega)]
  exact zero

theorem prepared_prefix_correction_rejoins (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial
      (correction (preparedPrefix block)) 16 =
    firstRoundPrefix Cryptopals.MD4.initial (preparedPrefix block) 16 :=
  correction_rejoins_first_round_of_guards _ (prepared_prefix_guards block)

theorem prepared_prefix_correction_meets_d5_bit18 (block : Vector Word 16)
    (bad : (secondPrefix (preparedPrefix block) 2)[1].getLsbD 18 ≠
      (secondPrefix (preparedPrefix block) 1)[1].getLsbD 18) :
    (secondPrefix (correction (preparedPrefix block)) 2)[1].getLsbD 18 =
      (secondPrefix (correction (preparedPrefix block)) 1)[1].getLsbD 18 :=
  correction_meets_d5_bit18_of_guards _ (prepared_prefix_guards block) bad

end Cryptopals.MD4NaitoPrefix55
