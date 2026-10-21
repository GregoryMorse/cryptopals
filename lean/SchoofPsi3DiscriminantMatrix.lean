import SchoofPsi3Discriminant
import Mathlib.LinearAlgebra.Matrix.Determinant.Basic
import Mathlib.RingTheory.Polynomial.Resultant.Basic

/-! The modified Sylvester determinant underlying Mathlib's quartic
    discriminant definition, with the absent cubic coefficient set to zero. -/
namespace Cryptopals.SchoofPsi3DiscriminantMatrix

open Matrix
open Polynomial
open Cryptopals.SchoofPsi3Discriminant

def sylvesterQuartic {R : Type*} [CommRing R]
    (leading quadratic linear constant : R) : Matrix (Fin 7) (Fin 7) R :=
  !![constant,         0,        0, linear,             0,             0,      0;
     linear,    constant,        0, 2 * quadratic, linear,             0,      0;
     quadratic,   linear, constant,      0, 2 * quadratic,        linear,      0;
     0,       quadratic,   linear, 4 * leading,       0, 2 * quadratic, linear;
     leading,          0, quadratic,      0, 4 * leading,             0, 2 * quadratic;
     0,          leading,        0,      0,       0, 4 * leading,      0;
     0,                0,        1,      0,       0,             0,      4]

set_option maxHeartbeats 2000000 in
set_option maxRecDepth 2048 in
theorem sylvesterQuartic_det {R : Type*} [CommRing R]
    (leading quadratic linear constant : R) :
    (sylvesterQuartic leading quadratic linear constant).det =
      depressedQuarticDiscriminant leading quadratic linear constant := by
  simp [sylvesterQuartic, depressedQuarticDiscriminant,
    Matrix.det_succ_row_zero, Fin.sum_univ_succ, Fin.succAbove,
    Matrix.cons_val', Matrix.cons_val_zero, Matrix.cons_val_one,
    Matrix.cons_val_fin_one, Matrix.cons_val]
  ring

noncomputable def depressedQuartic {R : Type*} [CommRing R]
    (leading quadratic linear constant : R) : Polynomial R :=
  C leading * X ^ 4 + C quadratic * X ^ 2 + C linear * X + C constant

theorem depressedQuartic_natDegree
    {R : Type*} [CommRing R] (leading quadratic linear constant : R)
    (nonzero : leading ≠ 0) :
    (depressedQuartic leading quadratic linear constant).natDegree = 4 := by
  unfold depressedQuartic
  compute_degree!

theorem depressedQuartic_coefficients
    {R : Type*} [CommRing R] (leading quadratic linear constant : R) :
    let f := depressedQuartic leading quadratic linear constant
    f.coeff 0 = constant ∧ f.coeff 1 = linear ∧
      f.coeff 2 = quadratic ∧ f.coeff 3 = 0 ∧
      f.coeff 4 = leading := by
  simp [depressedQuartic]

set_option maxHeartbeats 2000000 in
theorem sylvesterDeriv_of_natDegree_four
    {R : Type*} [CommRing R] (f : Polynomial R)
    (degree : f.natDegree = 4) (cubic : f.coeff 3 = 0) :
    let reindex : Fin (f.natDegree - 1 + f.natDegree) ≃ Fin 7 :=
      finCongr (by rw [degree])
    f.sylvesterDeriv.reindex reindex reindex =
      sylvesterQuartic (f.coeff 4) (f.coeff 2) (f.coeff 1) (f.coeff 0) := by
  intro reindex
  ext i j
  fin_cases i <;> fin_cases j <;>
    simp [reindex, sylvesterQuartic, Polynomial.sylvesterDeriv,
      Polynomial.sylvester, degree, cubic, Polynomial.coeff_derivative,
      Fin.addCases, Matrix.updateRow_apply, Matrix.cons_val',
      Matrix.cons_val_zero, Matrix.cons_val_one,
      Matrix.cons_val_fin_one, Matrix.cons_val,
      Matrix.reindex_apply, finCongr_apply, finCongr_symm,
      Fin.val_cast, Fin.ext_iff] <;> ring

theorem discr_of_depressed_quartic_coefficients
    {R : Type*} [CommRing R] (f : Polynomial R)
    (degree : f.natDegree = 4) (cubic : f.coeff 3 = 0) :
    f.discr = depressedQuarticDiscriminant
      (f.coeff 4) (f.coeff 2) (f.coeff 1) (f.coeff 0) := by
  let e : Fin (f.natDegree - 1 + f.natDegree) ≃ Fin 7 :=
    finCongr (by rw [degree])
  have matrix := sylvesterDeriv_of_natDegree_four f degree cubic
  dsimp only at matrix
  rw [Polynomial.discr, ← Matrix.det_reindex_self e, matrix,
    sylvesterQuartic_det]
  rw [degree]
  norm_num

theorem depressedQuartic_discr
    {R : Type*} [CommRing R]
    (leading quadratic linear constant : R) (nonzero : leading ≠ 0) :
    (depressedQuartic leading quadratic linear constant).discr =
      depressedQuarticDiscriminant leading quadratic linear constant := by
  let f := depressedQuartic leading quadratic linear constant
  obtain ⟨c0, c1, c2, c3, c4⟩ :=
    depressedQuartic_coefficients leading quadratic linear constant
  have degree := depressedQuartic_natDegree
    leading quadratic linear constant nonzero
  have formula := discr_of_depressed_quartic_coefficients f degree c3
  dsimp only [f] at formula
  simpa only [c0, c1, c2, c4] using formula

theorem psi3_polynomial_discr
    {R : Type*} [CommRing R] (a b : R) (three : (3 : R) ≠ 0) :
    (depressedQuartic 3 (6 * a) (12 * b) (-a ^ 2)).discr =
      -3 * (48 * (4 * a ^ 3 + 27 * b ^ 2)) ^ 2 := by
  rw [depressedQuartic_discr 3 (6 * a) (12 * b) (-a ^ 2) three]
  exact psi3_discriminant_as_minus_three_square a b

end Cryptopals.SchoofPsi3DiscriminantMatrix
