import P256MontgomeryFold
import WordMontgomerySelector
import WordMontgomeryHigh

set_option autoImplicit false

/-! The actual four-word subtraction, fifth-word SBB and conditional
restore, followed by composition with the four low-half folds. -/
namespace Cryptopals.P256MontgomeryFinish

open P256CarryLimb
open P256MontgomeryFold (prime)

theorem borrow_from_identity (bound low prime difference borrow : Nat) (_lowBound : low < bound)
    (_primeBound : prime < bound) (differenceBound : difference < bound) (bit : borrow ≤ 1)
    (equation : difference + prime = low + bound * borrow) :
    borrow = WordMontgomerySelector.lowBorrow low prime := by
  unfold WordMontgomerySelector.lowBorrow
  rcases Nat.le_one_iff_eq_zero_or_eq_one.1 bit with zero | one
  · simp only [zero, mul_zero, Nat.add_zero] at equation
    rw [ite_eq_right (by omega)]
    exact zero
  · simp only [one, mul_one] at equation
    rw [ite_eq_left (by omega)]
    exact one

theorem sub_borrow (words : Words) (within : bounded words) :
    (subChain words primeWords).2 = WordMontgomerySelector.lowBorrow (pack words) prime := by
  have law := subChain_correct words primeWords within primeWords_bounded
  rw [primeWords_pack] at law
  exact borrow_from_identity (radix ^ 4) (pack words) prime (pack (subChain words primeWords).1)
    (subChain words primeWords).2 (pack_lt_radix_four words within)
    P256MontgomeryFold.parameter_bounds.2.2.2 (pack_lt_radix_four _ law.2.1) law.2.2 law.1

theorem sub_value (words : Words) (within : bounded words) :
    pack (subChain words primeWords).1 = WordMontgomerySelector.lowDifference (radix ^ 4) (pack words) prime := by
  have law := (subChain_correct words primeWords within primeWords_bounded).1
  rw [primeWords_pack, sub_borrow words within] at law
  change pack (subChain words primeWords).1 + prime =
    pack words + radix ^ 4 * WordMontgomerySelector.lowBorrow (pack words) prime at law
  have scalar := WordMontgomerySelector.low_subtraction (radix ^ 4) prime (pack words)
    P256MontgomeryFold.parameter_bounds.2.2.2 (pack_lt_radix_four words within)
  omega

def select (words : Words) (top : Nat) : Words :=
  let lower := subChain words primeWords
  let upper := subStep top 0 lower.2
  if upper.2 = 1 then words else lower.1

theorem high_flag (words : Words) (within : bounded words) (top : Nat) :
    (subStep top 0 (subChain words primeWords).2).2 =
      WordMontgomerySelector.finalBorrow (pack words) prime top := by
  rw [sub_borrow words within]
  unfold subStep WordMontgomerySelector.finalBorrow
  simp only [Nat.zero_add]
  split_ifs <;> rfl

theorem select_pack (words : Words) (within : bounded words) (top : Nat) :
    pack (select words top) = WordMontgomerySelector.select (radix ^ 4) prime (pack words) top := by
  dsimp only [select]
  rw [high_flag words within top]
  unfold WordMontgomerySelector.select
  split
  · rfl
  · exact sub_value words within

theorem select_bounded (words : Words) (within : bounded words) (top : Nat) : bounded (select words top) := by
  dsimp only [select]
  split
  · exact within
  · exact (subChain_correct words primeWords within primeWords_bounded).2.1

theorem select_refines (words : Words) (within : bounded words) (top : Nat)
    (range : pack words + radix ^ 4 * top < radix ^ 4 + prime) :
    pack (select words top) = WordMontgomeryReduction.select (radix ^ 4) prime (pack words + radix ^ 4 * top) := by
  rw [select_pack words within top]
  exact WordMontgomerySelector.selected_value (radix ^ 4) prime (pack words) top
    P256MontgomeryFold.parameter_bounds.2.2.2 (pack_lt_radix_four words within) range

def finish (low high : Words) : Words :=
  let added := addChain high low
  select added.1 added.2

theorem finish_contract (low high : Words) (lowBound : bounded low) (highBound : bounded high)
    (range : pack low + pack high < radix ^ 4 + prime) :
    bounded (finish low high) ∧ pack (finish low high) =
      WordMontgomeryReduction.select (radix ^ 4) prime (pack low + pack high) := by
  have added := addChain_correct high low highBound lowBound
  have combined : pack (addChain high low).1 + radix ^ 4 * (addChain high low).2 = pack low + pack high := by
    exact added.1.trans (Nat.add_comm _ _)
  have fit : pack (addChain high low).1 + radix ^ 4 * (addChain high low).2 < radix ^ 4 + prime :=
    combined ▸ range
  have selected := select_refines (addChain high low).1 added.2.1 (addChain high low).2 fit
  exact ⟨select_bounded _ added.2.1 _, selected.trans (congrArg (WordMontgomeryReduction.select (radix ^ 4) prime) combined)⟩

def reduce (low high : Words) : Words := finish (P256MontgomeryFold.loop 4 low) high

theorem raw_product_bound (low high : Words) (lowBound : bounded low) (highBound : bounded high) :
    pack low + radix ^ 4 * pack high < radix ^ 4 * radix ^ 4 := by
  have l := pack_lt_radix_four low lowBound
  have h := pack_lt_radix_four high highBound
  have highLe : pack high + 1 ≤ radix ^ 4 := by omega
  have scaled := Nat.mul_le_mul_left (radix ^ 4) highLe
  nlinarith only [l, scaled]

theorem reduce_contract (low high : Words) (lowBound : bounded low) (highBound : bounded high) :
    bounded (reduce low high) ∧ pack (reduce low high) =
      WordMontgomeryReduction.select (radix ^ 4) prime
        (WordMontgomeryReduction.run radix prime 4 (pack low + radix ^ 4 * pack high)) := by
  have folded := P256MontgomeryFold.four_folds low lowBound
  have split := WordMontgomeryHigh.run_add_high radix prime P256MontgomeryFold.coefficient 4
    (pack low) (pack high) (by decide) P256MontgomeryFold.parameter_identity
  have fullBound := WordMontgomeryReduction.raw_run_bound radix prime P256MontgomeryFold.coefficient 4
    (pack low + radix ^ 4 * pack high) (by decide) P256MontgomeryFold.parameter_identity
    (raw_product_bound low high lowBound highBound)
  have total : pack (P256MontgomeryFold.loop 4 low) + pack high =
      WordMontgomeryReduction.run radix prime 4 (pack low + radix ^ 4 * pack high) :=
    (congrArg (fun value => value + pack high) folded.2).trans split.symm
  have finished := finish_contract (P256MontgomeryFold.loop 4 low) high folded.1 highBound (total ▸ fullBound)
  exact ⟨finished.1, finished.2.trans (congrArg (WordMontgomeryReduction.select (radix ^ 4) prime) total)⟩

theorem reduce_canonical (low high : Words) (lowBound : bounded low) (highBound : bounded high)
    (canonical : pack low + radix ^ 4 * pack high < prime * radix ^ 4) : pack (reduce low high) < prime := by
  rw [(reduce_contract low high lowBound highBound).2]
  exact (WordMontgomeryReduction.selected_canonical_iff _ _ _ P256MontgomeryFold.parameter_bounds.2.2.2
    (WordMontgomeryReduction.raw_run_bound radix prime P256MontgomeryFold.coefficient 4 _ (by decide)
      P256MontgomeryFold.parameter_identity (raw_product_bound low high lowBound highBound))).2
    (WordMontgomeryReduction.canonical_run_bound radix prime P256MontgomeryFold.coefficient 4 _ (by decide)
      P256MontgomeryFold.parameter_identity canonical)

end Cryptopals.P256MontgomeryFinish
