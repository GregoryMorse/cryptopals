import SchoofReferencePowerWork
import SchoofDivisionPrimitiveWork
import SchoofTwoTorsion

set_option autoImplicit false

/-! The literal cubic and standalone Frobenius power in the two-torsion
branch. Original signed curve coefficients are normalized here. Every
power output bound and polynomial representation is derived from the
generated reference-power report. -/
namespace Cryptopals.SchoofTwoCubicWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofSignedProductWork SchoofFixedCanonicalArrays

def low (p : Nat) (a b : Int) : List Int := [b % (p : Int), a % (p : Int), 0]
def literal (p : Nat) (a b : Int) : List Int := low p a b ++ [1]

theorem literal_normalization (p : Nat) (oneLt : 1 < p) (a b : Int) :
    normalizeFieldArray p [b, a, 0, 1] = literal p a b := by
  have one : (1 : Int) % (p : Int) = 1 := Int.emod_eq_of_lt (by decide) (by exact_mod_cast oneLt)
  simp [normalizeFieldArray, reduceIntegerCoefficients, trimIntegerHighZeros, literal, low, one]

theorem literal_length (p : Nat) (a b : Int) : (literal p a b).length = 4 := by
  simp [literal, low]

theorem low_length (p : Nat) (a b : Int) : (low p a b).length = 3 := rfl

theorem literal_canonical (p : Nat) (oneLt : 1 < p) (a b : Int) : Canonical p (literal p a b) := by
  rw [← literal_normalization p oneLt a b]
  exact normalized_canonical p (by omega) _

theorem literal_normalized (p : Nat) (oneLt : 1 < p) (a b : Int) :
    normalizeFieldArray p (literal p a b) = literal p a b := by
  rw [← literal_normalization p oneLt a b]
  exact normalizeFieldArray_idempotent p _

theorem literal_polynomial (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    denote p (literal p a b) = cubic (a : ZMod p) (b : ZMod p) := by
  simp [denote, literal, low, castCoefficients, fromCoefficients_cons, fromCoefficients_empty, cubic]
  ring

theorem x_normalized (p : Nat) (oneLt : 1 < p) : normalizeFieldArray p [0, 1] = [0, 1] := by
  have one : (1 : Int) % (p : Int) = 1 := Int.emod_eq_of_lt (by decide) (by exact_mod_cast oneLt)
  simp [normalizeFieldArray, reduceIntegerCoefficients, trimIntegerHighZeros, one]

theorem x_polynomial (p : Nat) [Fact (Nat.Prime p)] : denote p [0, 1] = X := by
  simp [denote, castCoefficients, fromCoefficients_cons, fromCoefficients_empty]

def inputCost (csharp : Bool) (p : Nat) (a b : Int) : Nat :=
  if csharp then SchoofDivisionPrimitiveWork.normalizeCost p [b, a, 0, 1] + 8
  else SchoofSchoolbookWork.charge b p + SchoofSchoolbookWork.charge a p + 8

def inputBudget (inputHeight height : Nat) : Nat :=
  SchoofDivisionPrimitiveWork.normalizeBudget (inputHeight + 1) height 4 +
    2 * (inputHeight + height + 1) ^ 2 + 8

theorem input_cost_bound (csharp : Bool) (p inputHeight height : Nat) (within : p < 2 ^ height)
    (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    inputCost csharp p a b ≤ inputBudget inputHeight height := by
  have raw : Bounded (inputHeight + 1) 4 [b, a, 0, 1] := by
    refine ⟨by simp, ?_⟩
    intro value member
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl
    · omega
    · omega
    · change 0 ≤ inputHeight + 1; omega
    · change 1 ≤ inputHeight + 1; omega
  have normalized := SchoofDivisionPrimitiveWork.normalize_cost_bound p (inputHeight + 1) height 4 within _ raw
  have aCost := SchoofSubtractionRowWork.charge_of_sizes a p inputHeight height ha (Nat.size_le.mpr within)
  have bCost := SchoofSubtractionRowWork.charge_of_sizes b p inputHeight height hb (Nat.size_le.mpr within)
  unfold inputCost inputBudget
  cases csharp <;> simp only [Bool.false_eq_true, ↓reduceIte] <;> omega

noncomputable def power (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :=
  SchoofReferencePowerWork.power csharp p (low p a b) 1 (by simp) p [0, 1]

theorem power_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    normalizeFieldArray p (power csharp p a b).value = (power csharp p a b).value :=
  SchoofReferencePowerWork.value_normalized csharp p (low p a b) 1 (by simp) p [0, 1]

theorem power_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    (power csharp p a b).value.length ≤ 3 := by
  simpa only [power, low_length] using SchoofReferencePowerWork.value_length csharp p (low p a b)
    1 (by simp) p [0, 1] (Or.inl (Fact.out : Nat.Prime p).pos)

theorem power_bounded (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2 ^ height) (a b : Int) : Bounded height 3 (power csharp p a b).value :=
  canonical_bounded p height 3 within _
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (power_canonical csharp p a b))
    (power_length csharp p a b)

theorem power_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    denote p (power csharp p a b).value = (X ^ p : Polynomial (ZMod p)) % cubic (a : ZMod p) (b : ZMod p) := by
  have actual := SchoofReferencePowerWork.canonical_remainder csharp p (low p a b) 1 (by simp)
    p [0, 1] (Or.inl (Fact.out : Nat.Prime p).pos)
  change denote p (power csharp p a b).value = _ at actual
  rw [x_polynomial, show low p a b ++ [1] = literal p a b from rfl, literal_polynomial] at actual
  exact actual

theorem power_policies_agree (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    (power false p a b).value = (power true p a b).value :=
  SchoofReferencePowerWork.policies_agree p (low p a b) 1 (by simp) p [0, 1]

def powerBudget (height : Nat) : Nat := SchoofReferencePowerWork.budget height 3 3 height

theorem power_cost_bound (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2 ^ height) (a b : Int) :
    SchoofReferencePowerWork.cost csharp p (low p a b) 1 (by simp) p [0, 1] ≤ powerBudget height := by
  have xCells := SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos
    [0, 1] (x_normalized p (Fact.out : Nat.Prime p).one_lt)
  have xBound : Bounded height 3 [0, 1] := canonical_bounded p height 3 within _ xCells (by simp)
  simpa only [low_length, powerBudget] using SchoofReferencePowerWork.cost_bound csharp p height 3 height within
    (low p a b) (by rw [low_length]) (by decide) 1 (by simp)
    (literal_canonical p (Fact.out : Nat.Prime p).one_lt a b) p (Nat.size_le.mpr within) [0, 1] xBound

end Cryptopals.SchoofTwoCubicWork
