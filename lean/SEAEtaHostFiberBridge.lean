import SEAEtaHostSpecialize
import Mathlib.Data.Fin.Rev
import Mathlib.Data.List.DropRight
import Mathlib.Tactic

set_option autoImplicit false

/-! Join the exact low-first host row array with the mathematically assembled
eta fiber. Newton stages run from leading X degree downward, whereas the
Python/C# relation stores rows in ascending X degree. -/
namespace Cryptopals.SEAEtaHostFiberBridge

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAEtaRelationSpecialization SEAEtaHostSpecialize

theorem from_coefficients_ofFn {R : Type*} [CommRing R] [DecidableEq R]
    (n : Nat) (f : Fin n → R) :
    fromCoefficients (List.ofFn f) = Polynomial.ofFn n f := by
  classical
  apply Polynomial.ext
  intro k
  by_cases within : k < n
  · rw [fromCoefficients_coeff_in_range _ k (by simpa using within),
      Polynomial.ofFn_coeff_eq_val_of_lt f within]
    simp
  · rw [fromCoefficients_coeff_outside _ k (by simpa using Nat.le_of_not_gt within),
      Polynomial.ofFn_coeff_eq_zero_of_ge f (Nat.le_of_not_gt within)]

theorem specialize_row_ofFn (p : Nat) (j : Int)
    (width : Nat) (row : Nat → Int) :
    (specializeRow p j
      (List.ofFn fun n : Fin width => row n.val) : ZMod p) =
        ∑ n ∈ Finset.range width, (row n : ZMod p) * (j : ZMod p) ^ n := by
  rw [specialize_row_correct]
  have castList :
      castCoefficients p (List.ofFn fun n : Fin width => row n.val) =
        List.ofFn (fun n : Fin width => (row n.val : ZMod p)) := by
    apply List.ext_get (by simp [castCoefficients_length])
    intro n left right
    have sourceRange : n < (List.ofFn fun n : Fin width => row n.val).length := by
      simpa only [castCoefficients_length] using left
    simpa [List.get_ofFn] using
      (castCoefficients_get p
        (List.ofFn fun n : Fin width => row n.val) n sourceRange)
  rw [castList, from_coefficients_ofFn,
    Polynomial.ofFn_eq_sum_monomial]
  simp only [Polynomial.eval_finsetSum]
  simp only [Polynomial.eval_monomial]
  rw [Finset.sum_fin_eq_sum_range]
  apply Finset.sum_congr rfl
  intro n member
  simp [Finset.mem_range.mp member]

theorem eval_row_ofFn (p : Nat) (j : Int)
    (width : Nat) (row : Nat → Int) :
    Polynomial.eval (j : ZMod p)
      (fromCoefficients (castCoefficients p
        (List.ofFn fun n : Fin width => row n.val))) =
      ∑ n ∈ Finset.range width, (row n : ZMod p) * (j : ZMod p) ^ n := by
  rw [← specialize_row_correct]
  exact specialize_row_ofFn p j width row

theorem specialize_row_append_zero (p : Nat) (j : Int)
    (row : List Int) :
    specializeRow p j (row ++ [0]) = specializeRow p j row := by
  induction row with
  | nil => simp [specializeRow]
  | cons head tail ih =>
      simpa only [List.cons_append, specializeRow] using
        congrArg (fun value : Int => (head + j * value) % p) ih

theorem specialize_row_trim (p : Nat) (j : Int)
    (row : List Int) :
    specializeRow p j (row.rdropWhile (· == 0)) =
      specializeRow p j row := by
  induction row using List.reverseRecOn with
  | nil => simp
  | append_singleton xs c ih =>
      by_cases zero : c = 0
      · subst c
        simp only [List.rdropWhile_concat]
        simp [ih, specialize_row_append_zero]
      · simp [zero]

def sourceRows (degree : Nat) (width : Nat → Nat)
    (row : Nat → Nat → Int) : List (List Int) :=
  List.ofFn fun x : Fin (degree + 1) =>
    List.ofFn fun n : Fin (width (degree - x.val)) =>
      row (degree - x.val) n.val

/-- Both hosts remove trailing zero Y coefficients before reversing their
Newton-stage rows into low-first X order. -/
def storedRows (degree : Nat) (width : Nat → Nat)
    (row : Nat → Nat → Int) : List (List Int) :=
  (sourceRows degree width row).map (List.rdropWhile (· == 0))

theorem specialize_stored_rows (p : Nat) (j : Int)
    (degree : Nat) (width : Nat → Nat)
    (row : Nat → Nat → Int) :
    specializeRows p j (storedRows degree width row) =
      specializeRows p j (sourceRows degree width row) := by
  simp only [storedRows, specializeRows, List.map_map]
  apply List.map_congr_left
  intro coefficients member
  exact specialize_row_trim p j coefficients

theorem assembled_fiber_eq_low_first {R : Type*}
    [CommRing R] [DecidableEq R]
    (degree : Nat) (width : Nat → Nat) (row : Nat → Nat → R)
    (j : R) :
    assembledFiber degree width row j =
      fromCoefficients (List.ofFn fun x : Fin (degree + 1) =>
        ∑ n ∈ Finset.range (width (degree - x.val)),
          row (degree - x.val) n * j ^ n) := by
  classical
  let term : Nat → R[X] := fun x =>
    monomial x (∑ n ∈ Finset.range (width (degree - x)),
      row (degree - x) n * j ^ n)
  calc
    assembledFiber degree width row j =
        ∑ x ∈ Finset.range (degree + 1), term x := by
      unfold assembledFiber
      rw [← Finset.sum_range_reflect term (degree + 1)]
      apply Finset.sum_congr rfl
      intro i member
      have bound := Finset.mem_range.mp member
      have reflected : degree + 1 - 1 - i = degree - i := by omega
      have back : degree - (degree - i) = i := by omega
      simp only [term, reflected, back]
    _ = ∑ x : Fin (degree + 1), term x.val := by
      exact (Fin.sum_univ_eq_sum_range term (degree + 1)).symm
    _ = fromCoefficients (List.ofFn fun x : Fin (degree + 1) =>
          ∑ n ∈ Finset.range (width (degree - x.val)),
            row (degree - x.val) n * j ^ n) := by
      rw [from_coefficients_ofFn, Polynomial.ofFn_eq_sum_monomial]

theorem source_rows_eq_field_fiber (p degree : Nat)
    (width : Nat → Nat) (row : Nat → Nat → Int) (j : Int) :
    fromCoefficients
      (castCoefficients p (specializeRows p j
        (storedRows degree width row))) =
      assembledFiber degree width
        (fun i n => (row i n : ZMod p)) (j : ZMod p) := by
  rw [specialize_stored_rows, specialize_rows_correct]
  rw [assembled_fiber_eq_low_first]
  congr 1
  simp only [sourceRows, List.map_ofFn]
  congr 1
  funext x
  exact eval_row_ofFn p j (width (degree - x.val))
    (row (degree - x.val))

def sourceWidth (ell i : Nat) : Nat :=
  i * SEAEtaParameters.sourceV ell / ell + 1

/-- A successful integer Newton construction, serialized in the hosts'
low-first X/Y row order and specialized by their modular Horner loop,
denotes the complete independently derived finite-field eta fiber. -/
theorem checked_host_fiber_eq_finite_fiber
    (p ell verificationTerms : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (guard : max 7 ell < p)
    (coeff : Nat → Nat → Int)
    (base : ∀ k < SEAEtaParameters.sourceV ell + 2 + verificationTerms,
      coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ ell + 1 →
      k < SEAEtaParameters.sourceV ell + 2 + verificationTerms →
      SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(SEAEtaPhase.hostNewtonTotal
          ell (SEAEtaParameters.sourceV ell) a
          (SEAEtaParameters.sourceV ell + 2 + verificationTerms) k
          (fun b c => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) ell (SEAEtaParameters.sourceS ell)
            (SEAEtaParameters.sourceV ell) b
            (SEAEtaParameters.sourceV ell + 2 + verificationTerms) c)
          coeff)) a = some (coeff a k))
    (j : Int) :
    fromCoefficients (castCoefficients p
      (specializeRows p j
        (storedRows (ell + 1) (sourceWidth ell)
          (SEAEtaRelationSpecialization.integerRow ell coeff)))) =
      assembledFiber (ell + 1) (sourceWidth ell)
        (SEAEtaRelationSpecialization.fieldRow p ell verificationTerms)
        (j : ZMod p) := by
  have rowCast : ∀ i ≤ ell + 1, ∀ n,
      (SEAEtaRelationSpecialization.integerRow ell coeff i n : ZMod p) =
        (SEAEtaRelationSpecialization.integerRow ell coeff i n : ZMod p) := by
    intros
    rfl
  have castAssembly := assembled_fiber_cast p (ell + 1)
    (sourceWidth ell) (SEAEtaRelationSpecialization.integerRow ell coeff)
    (fun i n => (SEAEtaRelationSpecialization.integerRow ell coeff i n : ZMod p))
    j rowCast
  have checked := checked_relation_specializes p ell verificationTerms
    guard coeff base accepted j
  calc
    _ = assembledFiber (ell + 1) (sourceWidth ell)
          (fun i n => (SEAEtaRelationSpecialization.integerRow ell coeff i n : ZMod p))
          (j : ZMod p) :=
      source_rows_eq_field_fiber p (ell + 1)
        (sourceWidth ell) (SEAEtaRelationSpecialization.integerRow ell coeff) j
    _ = (assembledFiber (ell + 1) (sourceWidth ell)
          (SEAEtaRelationSpecialization.integerRow ell coeff) j).map
          (Int.castRingHom (ZMod p)) := castAssembly.symm
    _ = assembledFiber (ell + 1) (sourceWidth ell)
          (SEAEtaRelationSpecialization.fieldRow p ell verificationTerms)
          (j : ZMod p) := by
      exact checked

end Cryptopals.SEAEtaHostFiberBridge
