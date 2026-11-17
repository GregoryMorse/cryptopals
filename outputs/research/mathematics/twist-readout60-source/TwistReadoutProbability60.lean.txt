import TwistPlan60
import TwistReadoutScan60
import TwistParityTags60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistReadoutProbability60
open TwistPlan60 TwistReadoutScan60

variable {Ω Tag : Type} [Fintype Ω] [DecidableEq Ω] [DecidableEq Tag]

def wrongGuesses (secret order : Nat) : Finset Nat :=
  (Finset.range (halfBudget order)).erase (TwistUnsignedOracle.unsignedResidue order secret)

def collision (guessTag : Ω → Nat → Nat → Tag) (observed : Ω → Nat → Tag)
    (order guess : Nat) : Finset Ω :=
  Finset.univ.filter fun sample => guessTag sample order guess = observed sample order

def scanFailure (guessTag : Ω → Nat → Nat → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat) : Finset Ω :=
  (orders referenceCount).toFinset.biUnion fun order =>
    (wrongGuesses secret order).biUnion fun guess => collision guessTag observed order guess

theorem wrong_count (secret order : Nat) (positive : 0 < order) :
    (wrongGuesses secret order).card = order / 2 := by
  have within := TwistUnsignedOracle.unsigned_within_half order secret positive
  rw [wrongGuesses, halfBudget, Finset.card_erase_of_mem (Finset.mem_range.mpr within), Finset.card_range]
  exact Nat.add_sub_cancel _ _

theorem no_false_match (guessTag : Ω → Nat → Nat → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat) (sample : Ω) (safe : sample ∉ scanFailure guessTag observed secret) :
    ∀ order ∈ orders referenceCount, ∀ guess < halfBudget order,
      guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
      guessTag sample order guess ≠ observed sample order := by
  intro order member guess within wrong matched
  apply safe
  exact Finset.mem_biUnion.mpr ⟨order, List.mem_toFinset.mpr member,
    Finset.mem_biUnion.mpr ⟨guess, by simp [wrongGuesses, within, wrong], by simp [collision, matched]⟩⟩

theorem exact_wrong_comparisons :
    (∑ order ∈ (orders referenceCount).toFinset, order / 2) = 1417906 := by
  rw [reference_orders]
  decide +kernel

/-- No independence between comparisons, queries, KDFs or MACs is used.
Each unequal canonical-input derived-tag pair contributes both terms. -/
theorem scan_count (guessTag : Ω → Nat → Nat → Tag) (observed : Ω → Nat → Tag) (secret : Nat)
    (pairLaw : ∀ order ∈ orders referenceCount, ∀ guess < halfBudget order,
      guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
      (collision guessTag observed order guess).card * 2^256 ≤ 2 * Fintype.card Ω) :
    (scanFailure guessTag observed secret).card * 2^256 ≤ 2835812 * Fintype.card Ω := by
  have bound : (scanFailure guessTag observed secret).card ≤
      ∑ order ∈ (orders referenceCount).toFinset, ∑ guess ∈ wrongGuesses secret order,
        (collision guessTag observed order guess).card := by
    apply Finset.card_biUnion_le.trans
    apply Finset.sum_le_sum
    intro order member
    exact Finset.card_biUnion_le
  calc
    _ ≤ (∑ order ∈ (orders referenceCount).toFinset, ∑ guess ∈ wrongGuesses secret order,
        (collision guessTag observed order guess).card) * 2^256 := Nat.mul_le_mul_right _ bound
    _ = ∑ order ∈ (orders referenceCount).toFinset, ∑ guess ∈ wrongGuesses secret order,
        (collision guessTag observed order guess).card * 2^256 := by simp [Finset.sum_mul]
    _ ≤ ∑ order ∈ (orders referenceCount).toFinset, ∑ _guess ∈ wrongGuesses secret order,
        2 * Fintype.card Ω := by
      apply Finset.sum_le_sum
      intro order member
      apply Finset.sum_le_sum
      intro guess present
      have properties : guess ≠ TwistUnsignedOracle.unsignedResidue order secret ∧ guess < halfBudget order := by
        simpa [wrongGuesses] using present
      exact pairLaw order (List.mem_toFinset.mp member) guess properties.2 properties.1
    _ = ∑ order ∈ (orders referenceCount).toFinset, (order / 2) * (2 * Fintype.card Ω) := by
      apply Finset.sum_congr rfl
      intro order member
      rw [Finset.sum_const, smul_eq_mul, wrong_count secret order (selected_primes order (List.mem_toFinset.mp member)).pos]
    _ = 2835812 * Fintype.card Ω := by rw [← Finset.sum_mul, exact_wrong_comparisons]; omega

/-- Allocation for the scan union plus the separate parity classifier.
Joining this to the actual complete client remains a separate obligation. -/
theorem scan_and_parity_count (guessTag : Ω → Nat → Nat → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat) (parityBad : Finset Ω)
    (scanBound : (scanFailure guessTag observed secret).card * 2^256 ≤ 2835812 * Fintype.card Ω)
    (parityBound : parityBad.card * 2^256 ≤ 2 * Fintype.card Ω) :
    ((scanFailure guessTag observed secret) ∪ parityBad).card * 2^128 ≤ Fintype.card Ω := by
  have total := Nat.mul_le_mul_right (2^256)
    (Finset.card_union_le (scanFailure guessTag observed secret) parityBad)
  have allocated : ((scanFailure guessTag observed secret) ∪ parityBad).card * 2^256 ≤
      2835814 * Fintype.card Ω := by nlinarith
  have numeric : 2835814 ≤ 2^128 := by decide +kernel
  have scaled := allocated.trans (Nat.mul_le_mul_right (Fintype.card Ω) numeric)
  have powers : (2 : Nat)^256 = 2^128 * 2^128 := by decide +kernel
  rw [powers, ← Nat.mul_assoc, Nat.mul_comm (2^128) (Fintype.card Ω)] at scaled
  exact Nat.le_of_mul_le_mul_right scaled (by decide +kernel)

end Cryptopals.TwistReadoutProbability60
