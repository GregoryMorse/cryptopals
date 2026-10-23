import SEAComplexOrderedG2Sum59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Absolute convergence of the regularized P series permits row sums.
The individual, unregularized two-dimensional weight-two sums are never
reordered. The shifted outer rows are proved summable from P plus G2. -/
namespace Cryptopals.SEAComplexOrderedP59

open Complex UpperHalfPlane SEAComplexPeriodPair SEAComplexOrderedG2Sum59

noncomputable def latticeIndex (z : UpperHalfPlane) :
    ℤ × ℤ ≃ (basePeriodPair z).lattice :=
  (Equiv.prodComm ℤ ℤ).trans (basePeriodPair z).latticeEquivProd.toEquiv.symm

theorem lattice_index_value (z : UpperHalfPlane) (pair : ℤ × ℤ) :
    (latticeIndex z pair : ℂ) = (pair.1 : ℂ) * z + pair.2 := by
  change ((basePeriodPair z).latticeEquivProd.symm (pair.2, pair.1) : ℂ) = _
  rw [PeriodPair.latticeEquiv_symm_apply]
  simp only [basePeriodPair, mul_one, add_comm]

noncomputable def pTerm (z : UpperHalfPlane) (q : ℂ) (pair : ℤ × ℤ) : ℂ :=
  1 / (q - ((pair.1 : ℂ) * z + pair.2)) ^ 2 -
    1 / ((pair.1 : ℂ) * z + pair.2) ^ 2

theorem p_term_summable (z : UpperHalfPlane) (q : ℂ) : Summable (pTerm z q) := by
  have absolute := (basePeriodPair z).hasSum_weierstrassP q |>.summable
  have transported := (latticeIndex z).summable_iff.mpr absolute
  change Summable (fun pair : ℤ × ℤ =>
    1 / (q - ((pair.1 : ℂ) * z + pair.2)) ^ 2 -
      1 / ((pair.1 : ℂ) * z + pair.2) ^ 2)
  simpa only [Function.comp_def, pTerm, lattice_index_value] using transported

theorem p_eq_product_sum (z : UpperHalfPlane) (q : ℂ) :
    (basePeriodPair z).weierstrassP q = ∑' pair : ℤ × ℤ, pTerm z q pair := by
  have reindex := (latticeIndex z).tsum_eq
    (fun l : (basePeriodPair z).lattice => 1 / (q - (l : ℂ)) ^ 2 - 1 / (l : ℂ) ^ 2)
  simpa only [PeriodPair.weierstrassP, pTerm, lattice_index_value] using reindex.symm

theorem p_row_sum (z : UpperHalfPlane) (q : ℂ) (m : ℤ) :
    (∑' n : ℤ, pTerm z q (m, n)) =
      horizontal ((m : ℂ) * z - q) - horizontal ((m : ℂ) * z) := by
  rw [horizontal, horizontal, ← (horizontal_summable ((m : ℂ) * z - q)).tsum_sub
    (horizontal_summable ((m : ℂ) * z))]
  apply tsum_congr
  intro n
  unfold pTerm
  ring

theorem p_eq_ordered_sum (z : UpperHalfPlane) (q : ℂ) :
    (basePeriodPair z).weierstrassP q =
      ∑' m : ℤ, (horizontal ((m : ℂ) * z - q) - horizontal ((m : ℂ) * z)) := by
  rw [p_eq_product_sum, (p_term_summable z q).tsum_prod]
  exact tsum_congr (p_row_sum z q)

theorem horizontal_rows_summable (z : UpperHalfPlane) :
    Summable (fun m : ℤ => horizontal ((m : ℂ) * z)) :=
  (e2_rows_summable z).congr (e2_row_eq_horizontal z)

theorem shifted_rows_summable (z : UpperHalfPlane) (q : ℂ) :
    Summable (fun m : ℤ => horizontal ((m : ℂ) * z - q)) := by
  have difference : Summable (fun m : ℤ =>
      horizontal ((m : ℂ) * z - q) - horizontal ((m : ℂ) * z)) :=
    (p_term_summable z q).prod.congr (p_row_sum z q)
  exact (difference.add (horizontal_rows_summable z)).congr
    (fun m => sub_add_cancel _ _)

theorem shifted_rows_value (z : UpperHalfPlane) (q : ℂ) :
    (∑' m : ℤ, horizontal ((m : ℂ) * z - q)) =
      (basePeriodPair z).weierstrassP q + EisensteinSeries.G2 z := by
  have difference := p_eq_ordered_sum z q
  rw [(shifted_rows_summable z q).tsum_sub (horizontal_rows_summable z),
    ← G2_eq_ordered_tsum] at difference
  exact sub_eq_iff_eq_add.mp difference.symm

end Cryptopals.SEAComplexOrderedP59
