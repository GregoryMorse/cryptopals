import Fault66CanonicalRoot
import Mathlib.FieldTheory.Finite.Basic
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PrimeRootModFour66

open FaultOracle

/-- Executable field-level version of the p = 3 (mod 4) square-root branch.
    It validates the computed root before selecting the smaller sign. -/
def canonicalRoot3 (p : Nat) [Fact p.Prime] (value : ZMod p) :
    Option (ZMod p) :=
  let root := value ^ ((p + 1) / 4)
  if root * root = value then
    some (if root.val ≤ (-root).val then root else -root)
  else none

theorem exponent_four (p : Nat) (modFour : p % 4 = 3) :
    4 * ((p + 1) / 4) = p + 1 := by omega

/-- The shortcut is complete on squares, including the zero square. -/
theorem candidate_square_of_square (p : Nat) [Fact p.Prime]
    (modFour : p % 4 = 3) (value sourceRoot : ZMod p)
    (square : sourceRoot * sourceRoot = value) :
    (value ^ ((p + 1) / 4)) * (value ^ ((p + 1) / 4)) = value := by
  let exponent := (p + 1) / 4
  have four : 4 * exponent = p + 1 := exponent_four p modFour
  have squareEq : value = sourceRoot ^ 2 := by
    simpa only [pow_two] using square.symm
  by_cases zero : sourceRoot = 0
  · subst sourceRoot
    have valueZero : value = 0 := by simpa using squareEq
    subst value
    simp
    omega
  · have fermat : sourceRoot ^ (p - 1) = 1 :=
      ZMod.pow_card_sub_one_eq_one zero
    have split : p + 1 = (p - 1) + 2 := by omega
    calc
      (value ^ exponent) * (value ^ exponent) = value ^ (exponent + exponent) := by
        rw [← pow_add]
      _ = value ^ (2 * exponent) := by congr 1; omega
      _ = (sourceRoot ^ 2) ^ (2 * exponent) := by rw [squareEq]
      _ = sourceRoot ^ (2 * (2 * exponent)) := by rw [← pow_mul]
      _ = sourceRoot ^ (p + 1) := by congr 1; omega
      _ = sourceRoot ^ 2 := by rw [split, pow_add, fermat, one_mul]
      _ = value := squareEq.symm

/-- The executable branch exactly refines the canonical mathematical root
    specification on every prime congruent to 3 modulo 4. -/
theorem canonical_root3_eq_spec (p : Nat) [Fact p.Prime]
    (modFour : p % 4 = 3) (value : ZMod p) :
    canonicalRoot3 p value = canonicalSquareRoot p value := by
  let candidate := value ^ ((p + 1) / 4)
  by_cases square : candidate * candidate = value
  · let chosen := if candidate.val ≤ (-candidate).val then candidate else -candidate
    have chosenSquare : chosen * chosen = value := by
      dsimp [chosen]
      split_ifs with smaller
      · exact square
      · simpa only [mul_neg, neg_mul, neg_neg] using square
    have chosenMinimal : chosen.val ≤ (-chosen).val := by
      dsimp [chosen]
      split_ifs with smaller
      · exact smaller
      · simpa only [neg_neg] using Nat.le_of_lt (Nat.lt_of_not_ge smaller)
    have specified := canonical_square_root_of_solution p value chosen
      chosenSquare chosenMinimal
    change (if candidate * candidate = value then some chosen else none) =
      canonicalSquareRoot p value
    simp only [square, ↓reduceIte]
    exact specified.symm
  · have nonsquare : ¬∃ root : ZMod p, root * root = value := by
      intro existsRoot
      obtain ⟨root, rootSquare⟩ := existsRoot
      exact square (candidate_square_of_square p modFour value root rootSquare)
    have absent : canonicalSquareRoot p value = none := by
      cases found : canonicalSquareRoot p value with
      | none => rfl
      | some root =>
          exact False.elim (nonsquare ⟨root,
            canonical_square_root_sound p value root found⟩)
    change (if candidate * candidate = value then
        some (if candidate.val ≤ (-candidate).val then candidate else -candidate)
        else none) = canonicalSquareRoot p value
    simp [square, absent]

end Cryptopals.PrimeRootModFour66
