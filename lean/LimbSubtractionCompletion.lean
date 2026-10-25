import LimbSourceLayout

set_option autoImplicit false

/-! Compose the literal word arithmetic, ordered loops and source layouts
with the already-proved noncanonical subtraction interval. No point
formula, observation, adaptive recovery or execution claim is included. -/
namespace Cryptopals.LimbSubtractionCompletion

open Cryptopals.P256CarryLimb
open Cryptopals.P256CarryFault
open Cryptopals.LimbWordArithmetic
open Cryptopals.LimbArrayLoops
open Cryptopals.LimbSourceLayout

def pythonSelector (borrow carry : Nat) : Nat :=
  ((if borrow = 1 then radix - 1 else 0) + carry) &&& (radix - 1)

def csharpSelector (borrow carry : Nat) : Nat :=
  ((if borrow = 1 then radix - 1 else 0) + carry) % radix

theorem python_selector_exact (borrow carry : Nat) : pythonSelector borrow carry = selector borrow carry := by
  exact word_mask _ 64

theorem csharp_selector_exact (borrow carry : Nat) : csharpSelector borrow carry = selector borrow carry := rfl

def run (step : Nat → Nat → Nat → Nat × Nat) (select : Nat → Nat → Nat) (a b : Nat) : Nat :=
  let subtraction := scan step ((split a).zip (split b)) 0
  let correction := scan widenedAdd (subtraction.words.zip (split prime)) 0
  if select subtraction.final correction.final = 0 then join correction.words else join subtraction.words

theorem stage_lengths (step : Nat → Nat → Nat → Nat × Nat) (a b : Nat) :
    let subtraction := scan step ((split a).zip (split b)) 0
    let correction := scan widenedAdd (subtraction.words.zip (split prime)) 0
    subtraction.words.length = 4 ∧ subtraction.flags.length = 4 ∧
      correction.words.length = 4 ∧ correction.flags.length = 4 := by
  dsimp only
  have firstStage := scan_lengths step ((split a).zip (split b)) 0
  simp only [List.length_zip, split_length, Nat.min_self] at firstStage
  have secondStage := scan_lengths widenedAdd ((scan step ((split a).zip (split b)) 0).words.zip (split prime)) 0
  simp only [List.length_zip, firstStage.1, split_length, Nat.min_self] at secondStage
  exact ⟨firstStage.1, firstStage.2, secondStage⟩

theorem total_word_visits (step : Nat → Nat → Nat → Nat × Nat) (a b : Nat) :
    let subtraction := scan step ((split a).zip (split b)) 0
    let correction := scan widenedAdd (subtraction.words.zip (split prime)) 0
    subtraction.flags.length + correction.flags.length = 8 := by
  have lengths := stage_lengths step a b
  dsimp only at lengths ⊢
  rw [lengths.2.1, lengths.2.2.2]

theorem run_exact (step : Nat → Nat → Nat → Nat × Nat) (select : Nat → Nat → Nat)
    (stepSame : ∀ left right incoming, left < radix → right < radix → incoming ≤ 1 →
      step left right incoming = subStep left right incoming)
    (selectSame : ∀ borrow carry, select borrow carry = selector borrow carry) (a b : Nat) :
    run step select a b = limbOutput a b := by
  have subSame := scan_refines step subStep stepSame
    (fun left right incoming hl hr hb => (subStep_identity left right incoming hl hr hb).2.2)
    (pairs (unpack a) (unpack b)) 0 (pairs_bounded _ _ (unpack_bounded a) (unpack_bounded b)) (by decide)
  unfold run
  rw [split_exact a, split_exact b]
  change (if select (scan step (pairs (unpack a) (unpack b)) 0).final
      (scan widenedAdd ((scan step (pairs (unpack a) (unpack b)) 0).words.zip (split prime)) 0).final = 0 then
        join (scan widenedAdd ((scan step (pairs (unpack a) (unpack b)) 0).words.zip (split prime)) 0).words
      else join (scan step (pairs (unpack a) (unpack b)) 0).words) = limbOutput a b
  rw [subSame, sub_chain_words, sub_chain_final, split_prime]
  have subBound := (subChain_correct (unpack a) (unpack b) (unpack_bounded a) (unpack_bounded b)).2.1
  have addSame := widened_add_scan (pairs (subChain (unpack a) (unpack b)).1 primeWords) 0
    (pairs_bounded _ _ subBound primeWords_bounded) (by decide)
  change (if select (subChain (unpack a) (unpack b)).2
      (scan widenedAdd (pairs (subChain (unpack a) (unpack b)).1 primeWords) 0).final = 0 then
        join (scan widenedAdd (pairs (subChain (unpack a) (unpack b)).1 primeWords) 0).words
      else join (wordsList (subChain (unpack a) (unpack b)).1)) = limbOutput a b
  rw [addSame, add_chain_words, add_chain_final, selectSame, join_exact, join_exact,
    pack_list_exact, pack_list_exact]
  rfl

def python (a b : Nat) : Nat := run pythonSub pythonSelector a b
def csharp (a b : Nat) : Nat := run csharpSub csharpSelector a b

theorem python_exact (a b : Nat) : python a b = limbOutput a b :=
  run_exact pythonSub pythonSelector python_sub_eq python_selector_exact a b

theorem csharp_exact (a b : Nat) : csharp a b = limbOutput a b :=
  run_exact csharpSub csharpSelector csharp_sub_eq csharp_selector_exact a b

theorem variants_agree (a b : Nat) : python a b = csharp a b := (python_exact a b).trans (csharp_exact a b).symm

theorem python_interval (a b : Nat) (ha : a < prime) (hb : b < prime) : python a b = buggySub a b :=
  (python_exact a b).trans (limbOutput_eq_buggySub a b ha hb)

theorem csharp_interval (a b : Nat) (ha : a < prime) (hb : b < prime) : csharp a b = buggySub a b :=
  (csharp_exact a b).trans (limbOutput_eq_buggySub a b ha hb)

theorem noncanonical_iff (a b : Nat) (ha : a < prime) (hb : b < prime) :
    (prime ≤ python a b ↔ b ≤ a ∧ a - b < gap) ∧
      (prime ≤ csharp a b ↔ b ≤ a ∧ a - b < gap) := by
  rw [python_interval a b ha hb, csharp_interval a b ha hb]
  exact ⟨buggy_sub_noncanonical_iff a b ha hb, buggy_sub_noncanonical_iff a b ha hb⟩

theorem output_bounds (a b : Nat) (ha : a < prime) (hb : b < prime) :
    python a b < limbModulus ∧ csharp a b < limbModulus := by
  rw [python_interval a b ha hb, csharp_interval a b ha hb]
  exact ⟨buggy_sub_fits_limb a b ha hb, buggy_sub_fits_limb a b ha hb⟩

theorem field_residue (a b : Nat) (ha : a < prime) (hb : b < prime) :
    python a b % prime = reducedSub a b ∧ csharp a b % prime = reducedSub a b := by
  rw [python_interval a b ha hb, csharp_interval a b ha hb]
  exact ⟨buggy_sub_field_residue a b ha hb, buggy_sub_field_residue a b ha hb⟩

theorem three_branches (a b : Nat) (ha : a < prime) (hb : b < prime) :
    (a < b → python a b = a + prime - b) ∧
      (b ≤ a → a - b < gap → python a b = a - b + prime) ∧
      (b ≤ a → gap ≤ a - b → python a b = a - b) := by
  rw [python_interval a b ha hb]
  constructor
  · intro less
    simp only [buggySub, ite_eq_right (by omega : ¬b ≤ a)]
  constructor
  · intro lower within
    simp only [buggySub, ite_eq_left lower, ite_eq_left within]
  · intro lower outside
    simp only [buggySub, ite_eq_left lower, ite_eq_right (by omega : ¬a - b < gap)]

theorem equal_operands (a : Nat) (ha : a < prime) : python a a = prime ∧ csharp a a = prime := by
  rw [python_interval a a ha ha, csharp_interval a a ha ha]
  simp [buggySub, gap_pos]

theorem exact_threshold : python gap 0 = gap ∧ csharp gap 0 = gap := by
  rw [python_interval gap 0 gap_lt_prime prime_pos, csharp_interval gap 0 gap_lt_prime prime_pos]
  simp [buggySub]

end Cryptopals.LimbSubtractionCompletion
