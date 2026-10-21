import SchoofIntegerCertificate

set_option maxHeartbeats 800000

/-! The integer-array zero-or-unit decision used before a component branch.
`none` requests refinement of the component. A returned Boolean is proved
correct at every compatible curve point, for both manual norm reducers. -/
namespace Cryptopals.SchoofIntegerZeroTest

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofComponentSplit

abbrev Coordinate := Pair (List Int)

noncomputable def zeroTestWith (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (value : Coordinate) : Option Bool :=
  if value.constant = [] ∧ value.timesY = [] then some true
  else if sourceMonicGcd p (norm value) (initial ++ [1]) = [1] then some false
  else none

theorem zeroTestWith_sound (p : Nat) [Fact (Nat.Prime p)]
    {E : Type*} [Field E] (hom : ZMod p →+* E)
    (initial f : List Int) (norm : Coordinate → List Int)
    (value : Coordinate) (x y : E) (result : Bool)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0)
    (curve : y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x)
    (normMeaning : (fromCoefficients (castCoefficients p (norm value))).eval₂ hom x =
      (fromCoefficients (castCoefficients p value.constant)).eval₂ hom x ^ 2 -
        (fromCoefficients (castCoefficients p value.timesY)).eval₂ hom x ^ 2 *
          (fromCoefficients (castCoefficients p f)).eval₂ hom x)
    (returned : zeroTestWith p initial norm value = some result) :
    integerPairAt p hom x y value = 0 ↔ result = true := by
  by_cases empty : value.constant = [] ∧ value.timesY = []
  · have resultTrue : result = true := by
      rw [zeroTestWith, ite_eq_left empty] at returned
      exact (Option.some.inj returned).symm
    rw [resultTrue]
    simp [integerPairAt, empty.1, empty.2, castCoefficients, fromCoefficients_empty]
  · by_cases unit : sourceMonicGcd p (norm value) (initial ++ [1]) = [1]
    · have resultFalse : result = false := by
        rw [zeroTestWith, ite_eq_right empty, ite_eq_left unit] at returned
        exact (Option.some.inj returned).symm
      have normNonzero := sourceMonicGcd_one_excludes_shared_root
        p hom (initial ++ [1]) (norm value) x unit root
      have valueNonzero : integerPairAt p hom x y value ≠ 0 := by
        intro zero
        apply normNonzero
        rw [normMeaning, ← curve]
        change (fromCoefficients (castCoefficients p value.constant)).eval₂ hom x +
          (fromCoefficients (castCoefficients p value.timesY)).eval₂ hom x * y = 0 at zero
        calc
          _ = ((fromCoefficients (castCoefficients p value.constant)).eval₂ hom x +
              (fromCoefficients (castCoefficients p value.timesY)).eval₂ hom x * y) *
            ((fromCoefficients (castCoefficients p value.constant)).eval₂ hom x -
              (fromCoefficients (castCoefficients p value.timesY)).eval₂ hom x * y) := by ring
          _ = 0 := by rw [zero, zero_mul]
      simp [valueNonzero, resultFalse]
    · simp [zeroTestWith, empty, unit] at returned

noncomputable def pythonZeroTest (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (value : Coordinate) : Option Bool :=
  zeroTestWith p initial
    (fun v => pythonReducedNorm p initial 1 1 v.constant v.timesY f) value

noncomputable def csharpZeroTest (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (value : Coordinate) : Option Bool :=
  zeroTestWith p initial
    (fun v => csharpReducedNorm p initial 1 1 v.constant v.timesY f) value

theorem pythonNorm_at_root (p : Nat) [Fact (Nat.Prime p)]
    {E : Type*} [Field E] (hom : ZMod p →+* E)
    (initial u v f : List Int) (x : E)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0) :
    (fromCoefficients (castCoefficients p
      (pythonReducedNorm p initial 1 1 u v f))).eval₂ hom x =
      (fromCoefficients (castCoefficients p u)).eval₂ hom x ^ 2 -
        (fromCoefficients (castCoefficients p v)).eval₂ hom x ^ 2 *
          (fromCoefficients (castCoefficients p f)).eval₂ hom x := by
  have polynomial : fromCoefficients (castCoefficients p
      (pythonReducedNorm p initial 1 1 u v f)) =
      (fromCoefficients (castCoefficients p u) ^ 2 -
        fromCoefficients (castCoefficients p v) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])) := by
    simpa [integerNorm_correct, normalized_polynomial_is_scaled] using
      pythonReducedNorm_correct p initial u v f 1 1 (by simp)
  rw [polynomial, eval₂_remainder_at_root hom _ _ x root]
  simp only [eval₂_sub, eval₂_mul, eval₂_pow]

theorem csharpNorm_at_root (p : Nat) [Fact (Nat.Prime p)]
    {E : Type*} [Field E] (hom : ZMod p →+* E)
    (initial u v f : List Int) (x : E)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0) :
    (fromCoefficients (castCoefficients p
      (csharpReducedNorm p initial 1 1 u v f))).eval₂ hom x =
      (fromCoefficients (castCoefficients p u)).eval₂ hom x ^ 2 -
        (fromCoefficients (castCoefficients p v)).eval₂ hom x ^ 2 *
          (fromCoefficients (castCoefficients p f)).eval₂ hom x := by
  have polynomial : fromCoefficients (castCoefficients p
      (csharpReducedNorm p initial 1 1 u v f)) =
      (fromCoefficients (castCoefficients p u) ^ 2 -
        fromCoefficients (castCoefficients p v) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])) := by
    simpa [integerNorm_correct, normalized_polynomial_is_scaled] using
      csharpReducedNorm_correct p initial u v f 1 1 (by simp)
  rw [polynomial, eval₂_remainder_at_root hom _ _ x root]
  simp only [eval₂_sub, eval₂_mul, eval₂_pow]

theorem pythonZeroTest_sound (p : Nat) [Fact (Nat.Prime p)]
    {E : Type*} [Field E] (hom : ZMod p →+* E)
    (initial f : List Int) (value : Coordinate) (x y : E) (result : Bool)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0)
    (curve : y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x)
    (returned : pythonZeroTest p initial f value = some result) :
    integerPairAt p hom x y value = 0 ↔ result = true :=
  zeroTestWith_sound p hom initial f _ value x y result root curve
    (pythonNorm_at_root p hom initial value.constant value.timesY f x root) returned

theorem csharpZeroTest_sound (p : Nat) [Fact (Nat.Prime p)]
    {E : Type*} [Field E] (hom : ZMod p →+* E)
    (initial f : List Int) (value : Coordinate) (x y : E) (result : Bool)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0)
    (curve : y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x)
    (returned : csharpZeroTest p initial f value = some result) :
    integerPairAt p hom x y value = 0 ↔ result = true :=
  zeroTestWith_sound p hom initial f _ value x y result root curve
    (csharpNorm_at_root p hom initial value.constant value.timesY f x root) returned

end Cryptopals.SchoofIntegerZeroTest
