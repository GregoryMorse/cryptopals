import FiveModEightRoot66
import ConcreteCurve
import Fault66CanonicalRoot

set_option autoImplicit false
set_option maxRecDepth 10000

namespace Cryptopals.ConcreteFiveModEightRoot66

open Cryptopals.ConcreteCurve Cryptopals.FiveModEightRoot66
open Cryptopals.FaultOracle

private abbrev prime : Nat := 233970423115425145524320034830162017933
private abbrev k : Nat := 29246302889428143190540004353770252241
private instance : Fact (Nat.Prime prime) :=
  ⟨PrattField.published_field_prime_literal⟩

theorem field_five_mod_eight : prime = 8 * k + 5 := by decide

/-- Kernel-checked finite modular-power certificate for the correction
factor used at the recorded curve prime. -/
theorem two_correction_square :
    ((2 : F) ^ ((prime - 1) / 4)) *
      ((2 : F) ^ ((prime - 1) / 4)) = -1 := by
  decide +kernel

def correction : F := (2 : F) ^ ((prime - 1) / 4)

theorem correction_square : correction * correction = -1 := by
  exact two_correction_square

/-- Every square in the recorded field has the short corrected exponent
root; the theorem includes zero and both nonzero sign cases. -/
theorem concrete_root_sound (value : F)
    (square : ∃ root : F, root * root = value) :
    rootCandidate prime k value correction *
      rootCandidate prime k value correction = value :=
  root_candidate_sound prime k field_five_mod_eight correction
    correction_square value square

/-- The short route, followed by the minimal-sign choice, agrees exactly
with the canonical root specification for every square value. -/
theorem concrete_canonical_root (value : F)
    (square : ∃ root : F, root * root = value) :
    let root := rootCandidate prime k value correction
    canonicalSquareRoot prime value =
      some (if root.val ≤ (-root).val then root else -root) := by
  let root := rootCandidate prime k value correction
  change canonicalSquareRoot prime value =
    some (if root.val ≤ (-root).val then root else -root)
  have rootSquare : root * root = value :=
    concrete_root_sound value square
  by_cases smaller : root.val ≤ (-root).val
  · simpa only [smaller, ↓reduceIte] using
      (canonical_square_root_of_solution prime value root rootSquare smaller)
  · have negSquare : (-root) * (-root) = value := by
      simpa only [mul_neg, neg_mul, neg_neg] using rootSquare
    have negSmaller : (-root).val ≤ (-(-root)).val := by
      simpa only [neg_neg] using Nat.le_of_lt (Nat.lt_of_not_ge smaller)
    simpa only [smaller, ↓reduceIte] using
      (canonical_square_root_of_solution prime value (-root)
        negSquare negSmaller)

/-- A total field-level specification: square verification rejects nonsquares,
and the minimal-sign branch returns the canonical representative. -/
noncomputable def shortRoot (value : F) : Option F := by
  classical
  let root := rootCandidate prime k value correction
  exact if root * root = value then
    some (if root.val ≤ (-root).val then root else -root)
  else none

theorem short_root_eq_spec (value : F) :
    shortRoot value = canonicalSquareRoot prime value := by
  classical
  by_cases square : ∃ root : F, root * root = value
  · have sound := concrete_root_sound value square
    change (if rootCandidate prime k value correction *
        rootCandidate prime k value correction = value then
        some (if (rootCandidate prime k value correction).val ≤
            (-rootCandidate prime k value correction).val then
            rootCandidate prime k value correction
          else -rootCandidate prime k value correction)
      else none) = canonicalSquareRoot prime value
    exact (ite_eq_left sound).trans
      (concrete_canonical_root value square).symm
  · have noGuard : ¬rootCandidate prime k value correction *
        rootCandidate prime k value correction = value := by
      intro found
      exact square ⟨rootCandidate prime k value correction, found⟩
    have noSpec : canonicalSquareRoot prime value = none := by
      have noSquare : ¬∃ root : ZMod prime, root * root = value := square
      simp [canonicalSquareRoot, noSquare]
    simp [shortRoot, noGuard, noSpec]
    rfl

end Cryptopals.ConcreteFiveModEightRoot66
