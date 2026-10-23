import SEAEtaNewtonReweight59
import SEAEtaFiniteNewtonLoop
import Mathlib.RingTheory.RootsOfUnity.Complex

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Exact completion of the source's integer weighted Newton cells.
The integral resultant is a proof witness; Python/C# keep their efficient
manual recurrence. Every valid computed prefix extends with an accepted
division. No full successful-construction transcript is a premise. -/
namespace Cryptopals.SEAEtaIntegerSource59

open SEAEtaPhase SEAEtaClearedNewton59 SEAEtaClearedPowerSums59 SEAEtaNewtonReweight59
open SEAEtaWeightedNewtonSpecialization SEAEtaFiniteHostLoop SEAEtaFiniteNewtonLoop

noncomputable def sourceUnit (ell s precision : Nat) : Nat → Int :=
  SEAEtaFormalUnit.sourceUnitCell (R := Int) (ell*precision) ell s

noncomputable def sourceReciprocal (ell s precision : Nat) : PowerSeries Int :=
  PowerSeries.mk (inverseUnitCoefficient (finitePrefix (sourceUnit ell s precision) precision))

noncomputable def sourceCoefficient (ell s weight precision : Nat) (positive : 0<ell)
    (i n : Nat) : Int :=
  PowerSeries.coeff n (recoverySeries ell weight positive (sourceUnit ell s precision)
    ((ell:Int)^s) (sourceReciprocal ell s precision) i)

theorem source_power_sum_cell (ell s weight precision i n : Nat) (positive : 0<ell)
    (inside : n<precision) :
    PowerSeries.coeff n (normalizedPowerSum ell weight (sourceUnit ell s precision)
      ((ell:Int)^s) (sourceReciprocal ell s precision) i) =
        finiteTargetCell (R := Int) ell s weight i precision n :=
  finite_target_cell_is_normalized_power_sum ell s weight i precision n positive inside

theorem source_newton_recurrence {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell s weight precision : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (i n : Nat) (within : i≤ell+1) (inside : n<precision) :
    (i:Int)*sourceCoefficient ell s weight precision positive i n =
      -hostNewtonTotal ell weight i precision n
        (fun k => finiteTargetCell (R := Int) ell s weight k precision)
        (sourceCoefficient ell s weight precision positive) := by
  classical
  let U := sourceUnit ell s precision
  let V := sourceReciprocal ell s precision
  let C := sourceCoefficient ell s weight precision positive
  let sums : Nat → Nat → Int := fun k m =>
    PowerSeries.coeff m (normalizedPowerSum ell weight U ((ell:Int)^s) V k)
  have recurrence := integral_normalized_cell zeta ell weight positive primitive U ((ell:Int)^s) V i n within
  change (i:Int)*C i n = -(∑ j : Fin i, weightedTerm sums C (fun k => k*weight/ell) i j.val n) at recurrence
  rw [host_newton_total_eq_weighted ell weight i precision n _ _ inside]
  have totals : (∑ j : Fin i, weightedTerm sums C (fun k => k*weight/ell) i j.val n) =
      ∑ j : Fin i, weightedTerm (fun k => finiteTargetCell (R := Int) ell s weight k precision)
        C (fun k => k*weight/ell) i j.val n := by
    apply Finset.sum_congr rfl
    intro j _
    dsimp only [weightedTerm]
    split_ifs with guard
    · apply Finset.sum_congr rfl
      intro k member
      have retained : n-(i*weight/ell-j.val*weight/ell-(i-j.val)*weight/ell)-k<precision := by omega
      dsimp only [sums,U,V]
      rw [source_power_sum_cell ell s weight precision (i-j.val) _ positive retained]
    · rfl
  exact recurrence.trans (congrArg Neg.neg totals)

theorem checked_divide_product (i : Nat) (positive : 0 < i) (value : Int) :
    checkedDivide ((i:Int)*value) i=some value := by
  have nonzero : (i:Int)≠0 := by omega
  simp [checkedDivide,positive]
  exact Int.mul_ediv_cancel_left value nonzero

theorem source_checked_cell {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell s weight precision : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (i n : Nat) (iPositive : 0 < i) (within : i≤ell+1) (inside : n<precision) :
    checkedDivide (-hostNewtonTotal ell weight i precision n
      (fun k => finiteTargetCell (R := Int) ell s weight k precision)
      (sourceCoefficient ell s weight precision positive)) i =
        some (sourceCoefficient ell s weight precision positive i n) := by
  rw [← source_newton_recurrence zeta ell s weight precision positive primitive i n within inside]
  exact checked_divide_product i iPositive _

private theorem primitive_unit_exists (ell : Nat) (positive : 0<ell) :
    ∃ zeta : Complexˣ, IsPrimitiveRoot zeta ell := by
  let z := Complex.exp (2*Real.pi*Complex.I/(ell:Complex))
  let zeta : Complexˣ := Units.mk0 z (Complex.exp_ne_zero _)
  have primitive : IsPrimitiveRoot z ell := Complex.isPrimitiveRoot_exp ell (Nat.ne_of_gt positive)
  exact ⟨zeta,IsPrimitiveRoot.coe_units_iff.mp primitive⟩

theorem integer_source_prefix_complete (ell s weight precision : Nat) (positive : 0<ell) :
    (∀ n<precision, sourceCoefficient ell s weight precision positive 0 n = if n=0 then 1 else 0) ∧
      ∀ i n, 0 < i → i≤ell+1 → n<precision →
        checkedDivide (-hostNewtonTotal ell weight i precision n
          (fun k => finiteTargetCell (R := Int) ell s weight k precision)
          (sourceCoefficient ell s weight precision positive)) i =
            some (sourceCoefficient ell s weight precision positive i n) := by
  obtain ⟨zeta,primitive⟩ := primitive_unit_exists ell positive
  constructor
  · intro n _
    rw [sourceCoefficient,recovery_series_zero zeta ell weight positive primitive]
    exact PowerSeries.coeff_one n
  · intro i n iPositive within inside
    exact source_checked_cell zeta ell s weight precision positive primitive i n iPositive within inside

theorem valid_prefix_next_cell_accepts (ell s weight precision : Nat) (positive : 0<ell)
    (previous : Nat → Nat → Int) (i n : Nat) (iPositive : 0 < i) (within : i≤ell+1) (inside : n<precision)
    (correctPrefix : ∀ j < i, ∀ m<precision, previous j m=sourceCoefficient ell s weight precision positive j m) :
    checkedDivide (-hostNewtonTotal ell weight i precision n
      (fun k => finiteTargetCell (R := Int) ell s weight k precision) previous) i =
        some (sourceCoefficient ell s weight precision positive i n) := by
  classical
  have total : hostNewtonTotal ell weight i precision n
      (fun k => finiteTargetCell (R := Int) ell s weight k precision) previous =
      hostNewtonTotal ell weight i precision n
        (fun k => finiteTargetCell (R := Int) ell s weight k precision)
        (sourceCoefficient ell s weight precision positive) := by
    rw [host_newton_total_eq_weighted ell weight i precision n _ _ inside,
      host_newton_total_eq_weighted ell weight i precision n _ _ inside]
    apply Finset.sum_congr rfl
    intro j _
    dsimp only [weightedTerm]
    split_ifs with guard
    · apply Finset.sum_congr rfl
      intro k member
      have retained : k<precision := by have := Finset.mem_range.mp member; omega
      rw [correctPrefix j.val j.isLt k retained]
    · rfl
  rw [total]
  exact (integer_source_prefix_complete ell s weight precision positive).2 i n iPositive within inside

end Cryptopals.SEAEtaIntegerSource59
