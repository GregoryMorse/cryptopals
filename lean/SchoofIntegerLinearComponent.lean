import SchoofIntegerSplitRequest

/-! Linear components retain the selected y sign by projecting their inputs
to constant pairs. All subsequent arithmetic stays constant; a failed norm
test can therefore request only a proper polynomial-factor refinement.
Squarefreeness excludes the source's nonzero-nilpotent error branch. -/
namespace Cryptopals.SchoofIntegerLinearComponent

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerOperations
open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofIntegerExceptions
open Cryptopals.SchoofIntegerValidity
open Cryptopals.SchoofIntegerSplitRequest
open Cryptopals.SchoofSplitTermination

def Constant (value : Coordinate) : Prop := value.timesY = []

private theorem multiply_nil_right (p : Nat) (values : List Int) :
    multiplyIntegerLoops p values [] = [] := by cases values <;> rfl

private theorem multiply_nil_left (p : Nat) (values : List Int) :
    multiplyIntegerLoops p [] values = [] := rfl

theorem integerOps_constant_closed (p : Nat) (reduce : List Int → List Int)
    (f : List Int) (zeroTest : Coordinate → Option Bool) (reduceZero : reduce [] = []) :
    Closed (integerOps p reduce f zeroTest) Constant := by
  constructor
  · rfl
  · rfl
  · intro left right leftConstant rightConstant
    change left.timesY = [] at leftConstant
    change right.timesY = [] at rightConstant
    change reduce (sourceIntegerAdd p left.timesY right.timesY) = []
    rw [leftConstant, rightConstant]
    simpa only [sourceIntegerAdd, addIntegerLists, reduceIntegerCoefficients,
      List.map_nil, trimIntegerHighZeros] using reduceZero
  · intro value valueConstant
    change value.timesY = [] at valueConstant
    change sourceIntegerNeg p value.timesY = []
    rw [valueConstant]
    rfl
  · intro left right leftConstant rightConstant
    change left.timesY = [] at leftConstant
    change right.timesY = [] at rightConstant
    change (integerPairMulWith p reduce f left right).timesY = []
    simp only [integerPairMulWith, leftConstant, rightConstant,
      multiply_nil_left, multiply_nil_right, reduceZero, sourceIntegerAdd, addIntegerLists,
      reduceIntegerCoefficients, List.map_nil, trimIntegerHighZeros]
  · intro value scalar valueConstant
    change value.timesY = [] at valueConstant
    change (integerPairMulWith p reduce f value
      ⟨reduceIntegerCoefficients p [Int.ofNat scalar], []⟩).timesY = []
    simp only [integerPairMulWith, valueConstant,
      multiply_nil_left, multiply_nil_right, reduceZero, sourceIntegerAdd, addIntegerLists,
      reduceIntegerCoefficients, List.map_nil, trimIntegerHighZeros]

theorem python_reduce_zero (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :
    pythonTorsionReduce p initial 1 1 [] = [] := by
  have polynomial := pythonTorsionReduce_correct p initial [] 1 1 (by simp)
  simp only [castCoefficients, fromCoefficients_empty,
    Polynomial.zero_modByMonic] at polynomial
  have empty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p _).mpr polynomial
  rwa [pythonTorsionReduce_canonical] at empty

theorem csharp_reduce_zero (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :
    csharpTorsionReduce p initial 1 1 [] = [] := by
  have polynomial := csharpTorsionReduce_correct p initial [] 1 1 (by simp)
  simp only [castCoefficients, fromCoefficients_empty,
    Polynomial.zero_modByMonic] at polynomial
  have empty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p _).mpr polynomial
  rwa [csharpTorsionReduce_canonical] at empty

theorem python_constant_closed (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => pythonReducedNorm p initial 1 1 v.constant v.timesY f)) :
    Closed (pythonOps p initial f cache) Constant :=
  integerOps_constant_closed p _ f _ (python_reduce_zero p initial)

theorem csharp_constant_closed (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => csharpReducedNorm p initial 1 1 v.constant v.timesY f)) :
    Closed (csharpOps p initial f cache) Constant :=
  integerOps_constant_closed p _ f _ (csharp_reduce_zero p initial)

/-- The zero-norm error branch is impossible for a nonzero canonical
constant pair on a squarefree component. The y-root sign is preserved
unchanged by each legal proper-factor split. -/
theorem linearPair_decision (p : Nat) [Fact (Nat.Prime p)]
    (initial f norm : List Int) (yRoot : Polynomial (ZMod p))
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (value : Coordinate) (valueValid : CoordinateValid p initial.length value)
    (constant : Constant value)
    (normCanonical : normalizeFieldArray p norm = norm)
    (normShort : norm.length < (initial ++ [1]).length)
    (normMeaning : fromCoefficients (castCoefficients p norm) =
      ((fromCoefficients (castCoefficients p value.constant)) ^ 2 -
        (fromCoefficients (castCoefficients p value.timesY)) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1]))) :
    (value.constant = [] ∧ value.timesY = []) ∨
      sourceMonicGcd p norm (initial ++ [1]) = [1] ∨
      Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), some yRoot⟩) := by
  rcases sourceGcdBranch_trichotomy p (fromCoefficients (castCoefficients p f))
      norm (initial ++ [1]) (some yRoot) parentCanonical normCanonical parentMonic
      normShort with unit | split | normZero
  · exact Or.inr (Or.inl unit)
  · exact Or.inr (Or.inr split)
  · left
    have degree := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
    simp only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] at degree
    have reduced := reduced_integer_array_degree p value.constant initial.length valueValid.1.2
    have squareZero : (fromCoefficients (castCoefficients p value.constant)) ^ 2 %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])) = 0 := by
      change value.timesY = [] at constant
      simpa only [normZero, constant, castCoefficients, fromCoefficients_empty,
        zero_pow (by decide : (2 : Nat) ≠ 0), zero_mul, sub_zero] using normMeaning.symm
    have polynomialZero := SchoofComponentSplit.reduced_square_zero_implies_zero
      (fromCoefficients (castCoefficients p (initial ++ [1])))
      (fromCoefficients (castCoefficients p value.constant)) parentMonic parentSquarefree
      (by rwa [degree.natDegree_eq]) squareZero
    have arrayZero := (normalizeFieldArray_eq_nil_iff_polynomial_zero p _).mpr polynomialZero
    rw [valueValid.1.1] at arrayZero
    exact ⟨arrayZero, constant⟩

private theorem failed_linear_split (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) (yRoot : Polynomial (ZMod p)) (norm : Coordinate → List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial norm)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (value : Coordinate) (valueValid : CoordinateValid p initial.length value)
    (constant : Constant value)
    (normCanonical : normalizeFieldArray p (norm value) = norm value)
    (normShort : (norm value).length < (initial ++ [1]).length)
    (normMeaning : fromCoefficients (castCoefficients p (norm value)) =
      ((fromCoefficients (castCoefficients p value.constant)) ^ 2 -
        (fromCoefficients (castCoefficients p value.timesY)) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])))
    (failed : SchoofIntegerZeroCache.cachedZeroTest p initial norm cache value = none) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), some yRoot⟩) := by
  rw [SchoofIntegerZeroCache.cachedZeroTest_eq_uncached] at failed
  rcases linearPair_decision p initial f (norm value) yRoot parentCanonical parentMonic
      parentSquarefree value valueValid constant normCanonical normShort normMeaning
      with empty | unit | split
  · simp [zeroTestWith, empty] at failed
  · by_cases empty : value.constant = [] ∧ value.timesY = []
    · simp [zeroTestWith, empty] at failed
    · simp [zeroTestWith, empty, unit] at failed
  · exact split

theorem python_failed_linear_test_has_split (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) (yRoot : Polynomial (ZMod p))
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => pythonReducedNorm p initial 1 1 v.constant v.timesY f))
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (value : Coordinate) (valueValid : CoordinateValid p initial.length value)
    (constant : Constant value)
    (failed : (pythonOps p initial f cache).isZero value = none) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), some yRoot⟩) := by
  apply failed_linear_split p initial f yRoot _ cache parentCanonical parentMonic
    parentSquarefree value valueValid constant
    (pythonReducedNorm_canonical p initial value.constant value.timesY f 1 1)
    (pythonReducedNorm_short p initial value.constant value.timesY f 1 1) _ failed
  simpa only [integerNorm_correct, normalized_polynomial_is_scaled, Int.cast_one,
    map_one, _root_.mul_one] using
    pythonReducedNorm_correct p initial value.constant value.timesY f 1 1 (by simp)

theorem csharp_failed_linear_test_has_split (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) (yRoot : Polynomial (ZMod p))
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => csharpReducedNorm p initial 1 1 v.constant v.timesY f))
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (value : Coordinate) (valueValid : CoordinateValid p initial.length value)
    (constant : Constant value)
    (failed : (csharpOps p initial f cache).isZero value = none) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), some yRoot⟩) := by
  apply failed_linear_split p initial f yRoot _ cache parentCanonical parentMonic
    parentSquarefree value valueValid constant
    (csharpReducedNorm_canonical p initial value.constant value.timesY f 1 1)
    (csharpReducedNorm_short p initial value.constant value.timesY f 1 1) _ failed
  simpa only [integerNorm_correct, normalized_polynomial_is_scaled, Int.cast_one,
    map_one, _root_.mul_one] using
    csharpReducedNorm_correct p initial value.constant value.timesY f 1 1 (by simp)

end Cryptopals.SchoofIntegerLinearComponent
