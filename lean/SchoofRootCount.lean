import SchoofDerivativeCheck
import SchoofOddDegree
import SchoofOddRootBridge
import SchoofCheckedDecision
import Mathlib.FieldTheory.Separable

/-! A geometric root-count criterion for the literal Schoof derivative check.
    This isolates the higher odd-index torsion-cardinality obligation. -/
namespace Cryptopals.SchoofRootCount

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofCheckedDecision
open Polynomial

/-- A full set of distinct roots in a splitting field makes a polynomial
    separable, hence squarefree over the prime field. -/
theorem squarefree_of_full_roots (p : Nat) [Fact (Nat.Prime p)]
    (parent : Polynomial (ZMod p)) (nonzero : parent ≠ 0)
    {K : Type*} [Field K] [Algebra (ZMod p) K]
    (splits : (parent.map (algebraMap (ZMod p) K)).Splits)
    (roots : Finset K)
    (allRoots : ∀ x ∈ roots,
      (parent.map (algebraMap (ZMod p) K)).eval x = 0)
    (full : parent.natDegree ≤ roots.card) : Squarefree parent := by
  classical
  have included : (roots : Set K) ⊆ parent.rootSet K := by
    intro x member
    apply (Polynomial.mem_rootSet_of_ne nonzero).2
    simpa only [Polynomial.aeval_def, Polynomial.eval₂_eq_eval_map] using
      allRoots x member
  have lower : roots.card ≤ Fintype.card (parent.rootSet K) := by
    rw [Polynomial.rootSet_def] at included
    simpa [Polynomial.rootSet_def] using Finset.card_le_card included
  have upper : Fintype.card (parent.rootSet K) ≤ parent.natDegree := by
    simpa [Set.ncard_coe_finset] using parent.ncard_rootSet_le K
  have exactCount : Fintype.card (parent.rootSet K) = parent.natDegree := by
    omega
  have separable :=
    (Polynomial.card_rootSet_eq_natDegree_iff_of_splits nonzero splits).mp
      exactCount
  exact separable.squarefree

/-- For a represented odd division polynomial, its geometric root count
    supplies the exact modeled derivative inverse checked by both hosts. -/
theorem source_odd_derivative_checked_of_full_roots (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial : List Int) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (canonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    {K : Type*} [Field K] [Algebra (ZMod p) K]
    (splits : ((fromCoefficients
      (castCoefficients p (initial ++ [1]))).map
        (algebraMap (ZMod p) K)).Splits)
    (roots : Finset K)
    (allRoots : ∀ x ∈ roots,
      ((fromCoefficients (castCoefficients p (initial ++ [1]))).map
        (algebraMap (ZMod p) K)).eval x = 0)
    (full : (ell ^ 2 - 1) / 2 ≤ roots.card) :
    CheckedInverse p initial
      (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) := by
  let parent := fromCoefficients (castCoefficients p (initial ++ [1]))
  have degree := (SchoofOddDegree.source_odd_degree p a b ell odd
    primeToField source represents).2
  have rawNonzero : fromCoefficients
      (castCoefficients p source.coefficient) ≠ 0 := by
    intro zero
    rw [zero] at degree
    simp at degree
    have atLeast : 3 ≤ ell := by omega
    have square : 9 ≤ ell ^ 2 := by nlinarith
    omega
  have scalarPolyNonzero : (C scalar : Polynomial (ZMod p)) ≠ 0 :=
    Polynomial.C_ne_zero.mpr scalarNonzero
  have parentDegree : parent.natDegree = (ell ^ 2 - 1) / 2 := by
    change (fromCoefficients (castCoefficients p (initial ++ [1]))).natDegree = _
    rw [modulusRepresentation,
      Polynomial.natDegree_mul rawNonzero scalarPolyNonzero]
    simpa using degree
  have parentNonzero : parent ≠ 0 := by
    intro zero
    rw [zero] at parentDegree
    simp at parentDegree
    have atLeast : 3 ≤ ell := by omega
    have square : 9 ≤ ell ^ 2 := by nlinarith
    omega
  have squarefree := squarefree_of_full_roots p parent parentNonzero
    splits roots allRoots (by simpa [parentDegree] using full)
  have positive := SchoofOddCubicCheck.source_odd_monic_positive p a b ell
    odd large primeToField source represents initial scalar scalarNonzero
    modulusRepresentation
  exact SchoofDerivativeCheck.squarefree_derivative_inverse_checked p
    initial positive canonical squarefree

/-- Once the distinct-root count is available, the two exact initial
    inverse checks needed by the Python and C# odd-torsion components both
    succeed. The cubic half needs only curve nonsingularity; the derivative
    half consumes the geometric root count. -/
theorem source_odd_initial_checks_of_full_roots (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (ell : Nat) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial cubicArray : List Int) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (canonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (cubicCanonical : normalizeFieldArray p cubicArray = cubicArray)
    (cubicRepresentation :
      fromCoefficients (castCoefficients p cubicArray) =
        cubic (a : ZMod p) (b : ZMod p))
    {K : Type*} [Field K] [Algebra (ZMod p) K]
    (splits : ((fromCoefficients
      (castCoefficients p (initial ++ [1]))).map
        (algebraMap (ZMod p) K)).Splits)
    (roots : Finset K)
    (allRoots : ∀ x ∈ roots,
      ((fromCoefficients (castCoefficients p (initial ++ [1]))).map
        (algebraMap (ZMod p) K)).eval x = 0)
    (full : (ell ^ 2 - 1) / 2 ≤ roots.card) :
    CheckedInverse p initial
        (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) ∧
      CheckedInverse p initial cubicArray := by
  constructor
  · exact source_odd_derivative_checked_of_full_roots p a b ell odd large
      primeToField source represents initial scalar scalarNonzero
      modulusRepresentation canonical splits roots allRoots full
  · exact SchoofOddCubicCheck.source_odd_cubic_inverse_checked p a b
      nonsingular ell odd source represents initial cubicArray scalar large
      primeToField canonical cubicCanonical scalarNonzero
      modulusRepresentation cubicRepresentation

/-- The root-count gate can be stated entirely for the classical division
    polynomial: the proven normalization equivalence transfers its roots
    to the source array before both host checks are discharged. -/
theorem source_odd_initial_checks_of_classical_roots (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (ell : Nat) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial cubicArray : List Int) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (canonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (cubicCanonical : normalizeFieldArray p cubicArray = cubicArray)
    (cubicRepresentation :
      fromCoefficients (castCoefficients p cubicArray) =
        cubic (a : ZMod p) (b : ZMod p))
    {K : Type*} [Field K] [IsAlgClosed K] [Algebra (ZMod p) K]
    (roots : Finset K)
    (classicalRoots : ∀ x ∈ roots,
      ((shortCurve ((algebraMap (ZMod p) K) (a : ZMod p))
        ((algebraMap (ZMod p) K) (b : ZMod p))).preΨ (ell : ℤ)).eval x = 0)
    (full : (ell ^ 2 - 1) / 2 ≤ roots.card) :
    CheckedInverse p initial
        (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) ∧
      CheckedInverse p initial cubicArray := by
  apply source_odd_initial_checks_of_full_roots p a b nonsingular ell odd
    large primeToField source represents initial cubicArray scalar
    scalarNonzero modulusRepresentation canonical cubicCanonical
    cubicRepresentation (IsAlgClosed.splits _) roots
  · intro x member
    have root :=
      (SchoofOddRootBridge.normalized_odd_root_iff_classical p a b
        ell odd source represents initial scalar scalarNonzero
        modulusRepresentation (algebraMap (ZMod p) K) x).2
        (classicalRoots x member)
    simpa only [Polynomial.eval₂_eq_eval_map] using root
  · exact full

/-- Squarefreeness of the classical odd division polynomial alone
    discharges the two initial inverse checks in the literal host arrays.
    The full geometric torsion count is not needed for this source gate. -/
theorem source_odd_initial_checks_of_classical_squarefree (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (ell : Nat) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial cubicArray : List Int) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (canonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (cubicCanonical : normalizeFieldArray p cubicArray = cubicArray)
    (cubicRepresentation :
      fromCoefficients (castCoefficients p cubicArray) =
        cubic (a : ZMod p) (b : ZMod p))
    (squarefree : Squarefree
      ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ))) :
    CheckedInverse p initial
        (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) ∧
      CheckedInverse p initial cubicArray := by
  have notEven : ¬ Even (ell : ℤ) := by
    obtain ⟨k, hk⟩ := odd
    intro even
    obtain ⟨j, hj⟩ := even
    omega
  have sourceEq :
      fromCoefficients (castCoefficients p source.coefficient) =
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ) := by
    have coefficient := congrArg Tagged.coefficient represents
    simpa [castTagged, classicalTagged, notEven] using coefficient
  have scalarUnit : IsUnit (C scalar : Polynomial (ZMod p)) := by
    exact Polynomial.isUnit_C.mpr (isUnit_iff_ne_zero.mpr scalarNonzero)
  have parentSquarefree : Squarefree
      (fromCoefficients (castCoefficients p (initial ++ [1]))) := by
    rw [modulusRepresentation, sourceEq]
    exact PerfectField.separable_iff_squarefree.mp
      ((PerfectField.separable_iff_squarefree.mpr squarefree).mul_unit
        scalarUnit)
  have positive := SchoofOddCubicCheck.source_odd_monic_positive
    p a b ell odd large primeToField source represents initial scalar
    scalarNonzero modulusRepresentation
  constructor
  · exact SchoofDerivativeCheck.squarefree_derivative_inverse_checked
      p initial positive canonical parentSquarefree
  · exact SchoofOddCubicCheck.source_odd_cubic_inverse_checked
      p a b nonsingular ell odd source represents initial cubicArray
      scalar large primeToField canonical cubicCanonical scalarNonzero
      modulusRepresentation cubicRepresentation

/-- The exact classical root count transfers to the unit-scaled monic
    polynomial that the Python and C# Schoof loops actually use. -/
theorem normalized_odd_root_count_of_classical_squarefree (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int)
    (ell : Nat) (odd : Odd ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial : List Int) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (squarefree : Squarefree
      ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ)))
    {K : Type*} [Field K] [IsAlgClosed K] [Algebra (ZMod p) K] :
    Fintype.card
      ((fromCoefficients (castCoefficients p (initial ++ [1]))).rootSet K) =
        (ell ^ 2 - 1) / 2 := by
  let classical := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ)
  let parent := fromCoefficients (castCoefficients p (initial ++ [1]))
  have notEven : ¬ Even (ell : ℤ) := by
    obtain ⟨k, hk⟩ := odd
    intro even
    obtain ⟨j, hj⟩ := even
    omega
  have sourceEq :
      fromCoefficients (castCoefficients p source.coefficient) =
        classical := by
    have coefficient := congrArg Tagged.coefficient represents
    simpa [castTagged, classicalTagged, classical, notEven] using coefficient
  have classicalNe : classical ≠ 0 := by
    exact (shortCurve (a : ZMod p) (b : ZMod p)).preΨ_ne_zero
      (by exact_mod_cast primeToField)
  have parentNe : parent ≠ 0 := by
    change fromCoefficients (castCoefficients p (initial ++ [1])) ≠ 0
    rw [modulusRepresentation, sourceEq]
    exact mul_ne_zero classicalNe (Polynomial.C_ne_zero.mpr scalarNonzero)
  have sameRoots : parent.rootSet K = classical.rootSet K := by
    ext x
    rw [Polynomial.mem_rootSet_of_ne parentNe,
      Polynomial.mem_rootSet_of_ne classicalNe]
    have evalEq : parent.eval₂ (algebraMap (ZMod p) K) x =
        classical.eval₂ (algebraMap (ZMod p) K) x *
          algebraMap (ZMod p) K scalar := by
      change (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂
          (algebraMap (ZMod p) K) x = _
      rw [modulusRepresentation, sourceEq, Polynomial.eval₂_mul,
        Polynomial.eval₂_C]
    have scalarExt : algebraMap (ZMod p) K scalar ≠ 0 := by
      simpa only [map_zero] using
        (RingHom.injective (algebraMap (ZMod p) K)).ne scalarNonzero
    simpa only [Polynomial.aeval_def, evalEq] using
      (mul_eq_zero_iff_right scalarExt)
  have separable : classical.Separable :=
    PerfectField.separable_iff_squarefree.mpr squarefree
  have roots : Fintype.card (classical.rootSet K) = classical.natDegree :=
    (Polynomial.card_rootSet_eq_natDegree_iff_of_splits
      classicalNe (IsAlgClosed.splits _)).mpr separable
  have rootCard : Fintype.card (parent.rootSet K) =
      (ell ^ 2 - 1) / 2 := by
    simpa only [sameRoots] using
      roots.trans (SchoofOddDegree.odd_classical_degree
        p a b ell odd primeToField)
  simpa only [parent] using rootCard

end Cryptopals.SchoofRootCount
