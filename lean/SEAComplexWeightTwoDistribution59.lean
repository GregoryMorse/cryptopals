import SEAComplexOrderedP59
import SEAComplexResidueEquiv59
import SEAComplexQuotientPeriods
import SEAComplexExceptionalScale

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Finite weight-two distribution with a proved summation order. The
ordinary and exceptional sums both include the zero representative, whose
regularized P value is zero. -/
namespace Cryptopals.SEAComplexWeightTwoDistribution59

open Complex UpperHalfPlane SEAComplexPeriodPair SEAComplexOrderedG2Sum59
open SEAComplexOrderedP59 SEAComplexResidueEquiv59 SEAComplexQuotientPeriods
open SEAComplexExceptionalScale

theorem ordinary_row_residue (z : UpperHalfPlane) (ell : Nat) [NeZero ell]
    (r k : Fin ell) (m : ℤ) :
    horizontal ((m : ℂ) * z - (k.val : ℂ) * ordinaryParameter z ell r) =
      horizontal ((residueEquiv ell (k, m) : ℤ) * (ordinaryParameter z ell r : ℂ)) := by
  have levelNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  have identity : (m : ℂ) * z - (k.val : ℂ) * ordinaryParameter z ell r =
      (residueEquiv ell (k, m) : ℤ) * (ordinaryParameter z ell r : ℂ) +
        ((-m * (r.val : ℤ) : ℤ) : ℂ) := by
    rw [residue_equiv_value]
    dsimp only [ordinaryParameter]
    push_cast
    field_simp [levelNonzero]
    ring
  rw [identity, horizontal_int_shift]

theorem ordinary_G2_distribution (z : UpperHalfPlane) (ell : Nat) [NeZero ell]
    (r : Fin ell) :
    EisensteinSeries.G2 (ordinaryParameter z ell r) =
      ∑ k : Fin ell, ((basePeriodPair z).weierstrassP
        ((k.val : ℂ) * ordinaryParameter z ell r) + EisensteinSeries.G2 z) := by
  let u := ordinaryParameter z ell r
  let e := residueEquiv ell
  have absolute : Summable (fun pair : Fin ell × ℤ => horizontal ((e pair : ℤ) * (u : ℂ))) := by
    simpa only [Function.comp_def] using e.summable_iff.mpr (horizontal_rows_summable u)
  have reindex := e.tsum_eq (fun n : ℤ => horizontal ((n : ℂ) * u))
  rw [G2_eq_ordered_tsum, ← reindex, absolute.tsum_prod, tsum_fintype]
  apply Finset.sum_congr rfl
  intro k _
  calc
    _ = ∑' m : ℤ, horizontal ((m : ℂ) * z - (k.val : ℂ) * u) := by
      apply tsum_congr
      intro m
      exact (ordinary_row_residue z ell r k m).symm
    _ = _ := shifted_rows_value z _

theorem ordinary_P_sum (z : UpperHalfPlane) (ell : Nat) [NeZero ell] (r : Fin ell) :
    (∑ k : Fin ell, (basePeriodPair z).weierstrassP
      ((k.val : ℂ) * ordinaryParameter z ell r)) =
        EisensteinSeries.G2 (ordinaryParameter z ell r) - (ell : ℂ) * EisensteinSeries.G2 z := by
  have distribution := ordinary_G2_distribution z ell r
  rw [Finset.sum_add_distrib, Finset.sum_const, Finset.card_univ, Fintype.card_fin,
    nsmul_eq_mul] at distribution
  exact eq_sub_iff_add_eq.mpr distribution.symm

theorem horizontal_division_distribution (ell : Nat) [NeZero ell] (v : ℂ) :
    (∑ k : Fin ell, horizontal (v - (k.val : ℂ) / ell)) =
      (ell : ℂ) ^ 2 * horizontal ((ell : ℂ) * v) := by
  have levelNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  let e := residueEquiv ell
  have absolute : Summable (fun pair : Fin ell × ℤ =>
      1 / ((ell : ℂ) * v + (e pair : ℤ)) ^ 2) := by
    simpa only [Function.comp_def] using e.summable_iff.mpr (horizontal_summable ((ell : ℂ) * v))
  have reindex : horizontal ((ell : ℂ) * v) =
      ∑ k : Fin ell, ∑' n : ℤ, 1 / ((ell : ℂ) * v + (e (k, n) : ℤ)) ^ 2 := by
    rw [horizontal, ← e.tsum_eq (fun n : ℤ => 1 / ((ell : ℂ) * v + n) ^ 2),
      absolute.tsum_prod, tsum_fintype]
  calc
    _ = ∑ k : Fin ell, ∑' n : ℤ,
        (ell : ℂ) ^ 2 * (1 / ((ell : ℂ) * v + (e (k, n) : ℤ)) ^ 2) := by
      apply Finset.sum_congr rfl
      intro k _
      unfold horizontal
      apply tsum_congr
      intro n
      have identity : v - (k.val : ℂ) / ell + n =
          ((ell : ℂ) * v + (e (k, n) : ℤ)) / ell := by
        dsimp only [e]
        rw [residue_equiv_value]
        push_cast
        field_simp [levelNonzero]
        ring
      rw [identity, div_pow, one_div_div]
      ring
    _ = (ell : ℂ) ^ 2 *
        (∑ k : Fin ell, ∑' n : ℤ, 1 / ((ell : ℂ) * v + (e (k, n) : ℤ)) ^ 2) := by
      rw [Finset.mul_sum]
      apply Finset.sum_congr rfl
      intro k _
      rw [tsum_mul_left]
    _ = _ := by rw [reindex]

theorem exceptional_G2_distribution (z : UpperHalfPlane) (ell : Nat) [NeZero ell] :
    (ell : ℂ) ^ 2 * EisensteinSeries.G2 (scaledExceptionalParameter z ell) =
      ∑ k : Fin ell, ((basePeriodPair z).weierstrassP ((k.val : ℂ) / ell) +
        EisensteinSeries.G2 z) := by
  have commute : (∑' m : ℤ, ∑ k : Fin ell,
      horizontal ((m : ℂ) * z - (k.val : ℂ) / ell)) =
      ∑ k : Fin ell, ∑' m : ℤ, horizontal ((m : ℂ) * z - (k.val : ℂ) / ell) :=
    Summable.tsum_finsetSum (fun k _ => shifted_rows_summable z ((k.val : ℂ) / ell))
  rw [← Finset.sum_congr rfl (fun k _ => shifted_rows_value z ((k.val : ℂ) / ell)),
    ← commute]
  calc
    _ = ∑' m : ℤ, (ell : ℂ) ^ 2 * horizontal ((ell : ℂ) * ((m : ℂ) * z)) := by
      rw [G2_eq_ordered_tsum, ← tsum_mul_left]
      apply tsum_congr
      intro m
      congr 2
      change (m : ℂ) * ((ell : ℂ) * z) = (ell : ℂ) * ((m : ℂ) * z)
      ring
    _ = _ := by
      apply tsum_congr
      intro m
      exact (horizontal_division_distribution ell ((m : ℂ) * z)).symm

theorem exceptional_P_sum (z : UpperHalfPlane) (ell : Nat) [NeZero ell] :
    (∑ k : Fin ell, (basePeriodPair z).weierstrassP ((k.val : ℂ) / ell)) =
      (ell : ℂ) ^ 2 * EisensteinSeries.G2 (scaledExceptionalParameter z ell) -
        (ell : ℂ) * EisensteinSeries.G2 z := by
  have distribution := exceptional_G2_distribution z ell
  rw [Finset.sum_add_distrib, Finset.sum_const, Finset.card_univ, Fintype.card_fin,
    nsmul_eq_mul] at distribution
  exact eq_sub_iff_add_eq.mpr distribution.symm

end Cryptopals.SEAComplexWeightTwoDistribution59
