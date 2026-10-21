import SchoofIntegerValidity
import SchoofSplitTermination

/-! Instantiate the reached-coordinate invariant with the hosts' canonical,
degree-bounded arrays. Every exception from a quadratic-component attempt
then supplies a covered, strictly decreasing factor/sign split. Linear
components and the concrete restart controller are separate obligations. -/
namespace Cryptopals.SchoofIntegerSplitRequest

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerOperations
open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofIntegerExceptions
open Cryptopals.SchoofIntegerValidity
open Cryptopals.SchoofSplitTermination

def ArrayValid (p degree : Nat) (values : List Int) : Prop :=
  normalizeFieldArray p values = values ∧ values.length ≤ degree

def CoordinateValid (p degree : Nat) (value : Coordinate) : Prop :=
  ArrayValid p degree value.constant ∧ ArrayValid p degree value.timesY

private theorem neg_valid (p degree : Nat) (values : List Int)
    (bounded : values.length ≤ degree) : ArrayValid p degree (sourceIntegerNeg p values) := by
  constructor
  · apply normalizeFieldArray_trim_of_reduced
    exact reduceIntegerCoefficients_reduced p _
  · exact (trimIntegerHighZeros_length_le _).trans (by
      simpa only [reduceIntegerCoefficients, List.length_map] using bounded)

theorem integerOps_closed (p degree : Nat) [Fact (Nat.Prime p)]
    (positive : 0 < degree) (reduce : List Int → List Int) (f : List Int)
    (zeroTest : Coordinate → Option Bool)
    (reduceValid : ∀ values, ArrayValid p degree (reduce values)) :
    Closed (integerOps p reduce f zeroTest) (CoordinateValid p degree) := by
  have nilValid : ArrayValid p degree [] := by
    simp [ArrayValid, normalizeFieldArray, reduceIntegerCoefficients, trimIntegerHighZeros]
  have oneValid : ArrayValid p degree [1] := by
    constructor
    · apply (normalizeFieldArray_eq_one_iff_polynomial_one p [1]).mpr
      simp [castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
    · simp only [List.length_singleton]
      omega
  constructor
  · exact ⟨nilValid, nilValid⟩
  · exact ⟨oneValid, nilValid⟩
  · intro left right _ _
    exact ⟨reduceValid _, reduceValid _⟩
  · intro value valueValid
    exact ⟨neg_valid p degree value.constant valueValid.1.2,
      neg_valid p degree value.timesY valueValid.2.2⟩
  · intro left right _ _
    exact ⟨reduceValid _, reduceValid _⟩
  · intro value scalar _
    exact ⟨reduceValid _, reduceValid _⟩

theorem pythonOps_closed (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) (positive : 0 < initial.length)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => pythonReducedNorm p initial 1 1 v.constant v.timesY f)) :
    Closed (pythonOps p initial f cache) (CoordinateValid p initial.length) := by
  apply integerOps_closed p initial.length positive
  intro values
  exact ⟨pythonTorsionReduce_canonical p initial values 1 1,
    pythonTorsionReduce_length_le p initial values 1 1⟩

theorem csharpOps_closed (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) (positive : 0 < initial.length)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => csharpReducedNorm p initial 1 1 v.constant v.timesY f)) :
    Closed (csharpOps p initial f cache) (CoordinateValid p initial.length) := by
  apply integerOps_closed p initial.length positive
  intro values
  exact ⟨csharpTorsionReduce_canonical p initial values 1 1,
    csharpTorsionReduce_length_le p initial values 1 1⟩

private theorem failed_not_zero_or_unit (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial norm) (value : Coordinate)
    (failed : SchoofIntegerZeroCache.cachedZeroTest p initial norm cache value = none) :
    ¬ (value.constant = [] ∧ value.timesY = []) ∧
      sourceMonicGcd p (norm value) (initial ++ [1]) ≠ [1] := by
  rw [SchoofIntegerZeroCache.cachedZeroTest_eq_uncached] at failed
  have notEmpty : ¬ (value.constant = [] ∧ value.timesY = []) := by
    intro empty
    simp [zeroTestWith, empty] at failed
  refine ⟨notEmpty, ?_⟩
  intro unit
  simp [zeroTestWith, notEmpty, unit] at failed

theorem python_failed_test_has_split (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => pythonReducedNorm p initial 1 1 v.constant v.timesY f))
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (value : Coordinate) (valueValid : CoordinateValid p initial.length value)
    (failed : (pythonOps p initial f cache).isZero value = none) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  have excluded := failed_not_zero_or_unit p initial _ cache value failed
  rcases pythonQuadraticPair_decision p initial value.constant value.timesY f
      parentCanonical valueValid.1.1 valueValid.2.1 parentMonic parentSquarefree
      valueValid.1.2 valueValid.2.2 with empty | unit | split
  · exact False.elim (excluded.1 empty)
  · exact False.elim (excluded.2 unit)
  · exact split

theorem csharp_failed_test_has_split (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => csharpReducedNorm p initial 1 1 v.constant v.timesY f))
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (value : Coordinate) (valueValid : CoordinateValid p initial.length value)
    (failed : (csharpOps p initial f cache).isZero value = none) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  have excluded := failed_not_zero_or_unit p initial _ cache value failed
  rcases csharpQuadraticPair_decision p initial value.constant value.timesY f
      parentCanonical valueValid.1.1 valueValid.2.1 parentMonic parentSquarefree
      valueValid.1.2 valueValid.2.2 with empty | unit | split
  · exact False.elim (excluded.1 empty)
  · exact False.elim (excluded.2 unit)
  · exact split

/-- No visited-branch premises: canonicality and degree bounds propagate
through the entire reached source attempt, including failed coordinates. -/
theorem traceScan_exception_valid {R : Type*} (ops : Arithmetic R) (valid : R → Prop)
    (closed : Closed ops valid) (a : R) (aValid : valid a)
    (characteristic ell : Nat) (point image second : SchoofProjective.Point R)
    (pointValid : PointValid valid point) (imageValid : PointValid valid image)
    (secondValid : PointValid valid second) (value : R)
    (failed : ops.isZero value = none)
    (raised : traceScan ops a characteristic ell point image second = .split value failed) :
    valid value := by
  have safe := traceScan_safe ops valid closed a aValid characteristic ell
    point image second pointValid imageValid secondValid
  rw [raised] at safe
  exact safe

theorem python_traceScan_exception_has_split (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) (positive : 0 < initial.length)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => pythonReducedNorm p initial 1 1 v.constant v.timesY f))
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (a : Coordinate) (aValid : CoordinateValid p initial.length a)
    (characteristic ell : Nat) (point image second : SchoofProjective.Point Coordinate)
    (pointValid : PointValid (CoordinateValid p initial.length) point)
    (imageValid : PointValid (CoordinateValid p initial.length) image)
    (secondValid : PointValid (CoordinateValid p initial.length) second)
    (value : Coordinate) (failed : (pythonOps p initial f cache).isZero value = none)
    (raised : traceScan (pythonOps p initial f cache) a characteristic ell
      point image second = .split value failed) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  exact python_failed_test_has_split p initial f cache parentCanonical parentMonic
    parentSquarefree value
    (traceScan_exception_valid _ _ (pythonOps_closed p initial f positive cache)
      a aValid characteristic ell point image second pointValid imageValid secondValid
      value failed raised) failed

theorem csharp_traceScan_exception_has_split (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) (positive : 0 < initial.length)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => csharpReducedNorm p initial 1 1 v.constant v.timesY f))
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (a : Coordinate) (aValid : CoordinateValid p initial.length a)
    (characteristic ell : Nat) (point image second : SchoofProjective.Point Coordinate)
    (pointValid : PointValid (CoordinateValid p initial.length) point)
    (imageValid : PointValid (CoordinateValid p initial.length) image)
    (secondValid : PointValid (CoordinateValid p initial.length) second)
    (value : Coordinate) (failed : (csharpOps p initial f cache).isZero value = none)
    (raised : traceScan (csharpOps p initial f cache) a characteristic ell
      point image second = .split value failed) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  exact csharp_failed_test_has_split p initial f cache parentCanonical parentMonic
    parentSquarefree value
    (traceScan_exception_valid _ _ (csharpOps_closed p initial f positive cache)
      a aValid characteristic ell point image second pointValid imageValid secondValid
      value failed raised) failed

end Cryptopals.SchoofIntegerSplitRequest
