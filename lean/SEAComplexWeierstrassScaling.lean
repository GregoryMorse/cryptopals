import SEAComplexFrickeAddition
import Mathlib.Tactic

set_option autoImplicit false

/-! Direct reindexing of Mathlib's full lattice sums proves the homothety
law for Weierstrass P and its derivative, including lattice and zero
arguments where complex inversion is totalized. -/
namespace Cryptopals.SEAComplexWeierstrassScaling

open SEAComplexPeriodPair
open SEAComplexEtaQuotientCoordinates
open SEAComplexAllQuotientPeriods
open SEAComplexLatticeCoordinates
open SEAComplexFrickePeriod

theorem inverse_scaled_pow (factor x : ℂ) (k : ℕ)
    (nonzero : factor ≠ 0) :
    factor ^ k * ((factor * x) ^ k)⁻¹ = (x ^ k)⁻¹ := by
  rw [mul_pow, mul_inv_rev]
  calc
    _ = (factor ^ k * (factor ^ k)⁻¹) * (x ^ k)⁻¹ := by ring
    _ = _ := by simp [pow_ne_zero k nonzero]

noncomputable def scaledLatticeEquiv (source target : PeriodPair)
    (factor : ℂ) (nonzero : factor ≠ 0)
    (correspondence : ∀ w : ℂ,
      w ∈ source.lattice ↔ factor * w ∈ target.lattice) :
    source.lattice ≃ target.lattice where
  toFun l := ⟨factor * l, (correspondence l).mp l.property⟩
  invFun l := ⟨factor⁻¹ * l, (correspondence _).mpr (by
    simp [nonzero, l.property])⟩
  left_inv l := by
    apply Subtype.ext
    simp [nonzero]
  right_inv l := by
    apply Subtype.ext
    simp [nonzero]

theorem weierstrassP_scale (source target : PeriodPair)
    (factor : ℂ) (nonzero : factor ≠ 0)
    (correspondence : ∀ w : ℂ,
      w ∈ source.lattice ↔ factor * w ∈ target.lattice)
    (z : ℂ) :
    source.weierstrassP z =
      factor ^ 2 * target.weierstrassP (factor * z) := by
  unfold PeriodPair.weierstrassP
  rw [← tsum_mul_left,
    ← (scaledLatticeEquiv source target factor nonzero correspondence).tsum_eq]
  apply tsum_congr
  intro l
  change 1 / (z - (l : ℂ)) ^ 2 - 1 / (l : ℂ) ^ 2 =
    factor ^ 2 *
      (1 / (factor * z - factor * (l : ℂ)) ^ 2 -
        1 / (factor * (l : ℂ)) ^ 2)
  rw [show factor * z - factor * (l : ℂ) =
      factor * (z - (l : ℂ)) by ring, mul_sub]
  have first := inverse_scaled_pow factor (z - (l : ℂ)) 2 nonzero
  have second := inverse_scaled_pow factor (l : ℂ) 2 nonzero
  simp only [one_div]
  rw [first, second]

theorem derivWeierstrassP_scale (source target : PeriodPair)
    (factor : ℂ) (nonzero : factor ≠ 0)
    (correspondence : ∀ w : ℂ,
      w ∈ source.lattice ↔ factor * w ∈ target.lattice)
    (z : ℂ) :
    source.derivWeierstrassP z =
      factor ^ 3 * target.derivWeierstrassP (factor * z) := by
  unfold PeriodPair.derivWeierstrassP
  rw [mul_neg]
  congr 1
  rw [← tsum_mul_left,
    ← (scaledLatticeEquiv source target factor nonzero correspondence).tsum_eq]
  apply tsum_congr
  intro l
  change 2 / (z - (l : ℂ)) ^ 3 =
    factor ^ 3 * (2 / (factor * z - factor * (l : ℂ)) ^ 3)
  rw [show factor * z - factor * (l : ℂ) =
      factor * (z - (l : ℂ)) by ring]
  simp only [div_eq_mul_inv]
  rw [show factor ^ 3 *
      (2 * ((factor * (z - (l : ℂ))) ^ 3)⁻¹) =
      2 * (factor ^ 3 * ((factor * (z - (l : ℂ))) ^ 3)⁻¹) by ring,
    inverse_scaled_pow factor (z - (l : ℂ)) 3 nonzero]

theorem quotientScale_ne_zero (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell)) :
    quotientScale τ ell index ≠ 0 := by
  cases index with
  | none => simp [quotientScale, τ.ne_zero]
  | some r => simp [quotientScale]

theorem indexed_lattice_homothety (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell)) (w : ℂ) :
    w ∈ (quotientPeriodPair τ ell index).lattice ↔
      quotientScale τ ell index * w ∈
        (basePeriodPair (quotientAnalyticParameter τ ell index)).lattice := by
  have h := quotient_period_homothety τ ell index w
  rw [← base_lattice_eq] at h
  simpa only [Submodule.mem_toAddSubgroup] using h

/-- The exact quotient period pair and normalized analytic parameter have
Weierstrass coordinates related by the homothety of their lattices. -/
theorem indexed_weierstrassP_scale (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell)) (z : ℂ) :
    (quotientPeriodPair τ ell index).weierstrassP z =
      quotientScale τ ell index ^ 2 *
        (basePeriodPair (quotientAnalyticParameter τ ell index)).weierstrassP
          (quotientScale τ ell index * z) :=
  weierstrassP_scale _ _ _ (quotientScale_ne_zero τ ell index)
    (indexed_lattice_homothety τ ell index) z

theorem indexed_derivWeierstrassP_scale (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell)) (z : ℂ) :
    (quotientPeriodPair τ ell index).derivWeierstrassP z =
      quotientScale τ ell index ^ 3 *
        (basePeriodPair (quotientAnalyticParameter τ ell index)).derivWeierstrassP
          (quotientScale τ ell index * z) :=
  derivWeierstrassP_scale _ _ _ (quotientScale_ne_zero τ ell index)
    (indexed_lattice_homothety τ ell index) z

/-- The exceptional analytic point coordinates undergo exactly the same
change as the proved Fricke elliptic-curve point equivalence. -/
theorem fricke_weierstrassP_coordinate (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (z : ℂ) :
    (basePeriodPair (frickeParameter τ ell)).weierstrassP
        ((-1 / (τ : ℂ)) * z) =
      (τ : ℂ) ^ 2 * (quotientPeriodPair τ ell none).weierstrassP z := by
  have h := indexed_weierstrassP_scale τ ell none z
  change (quotientPeriodPair τ ell none).weierstrassP z =
    (-1 / (τ : ℂ)) ^ 2 *
      (basePeriodPair (frickeParameter τ ell)).weierstrassP
        ((-1 / (τ : ℂ)) * z) at h
  have factor : (-1 / (τ : ℂ)) ^ 2 * (τ : ℂ) ^ 2 = 1 := by
    field_simp [τ.ne_zero]
  calc
    _ = ((-1 / (τ : ℂ)) ^ 2 * (τ : ℂ) ^ 2) *
        (basePeriodPair (frickeParameter τ ell)).weierstrassP
          ((-1 / (τ : ℂ)) * z) := by rw [factor]; ring
    _ = (τ : ℂ) ^ 2 *
        ((-1 / (τ : ℂ)) ^ 2 *
          (basePeriodPair (frickeParameter τ ell)).weierstrassP
            ((-1 / (τ : ℂ)) * z)) := by ring
    _ = _ := by rw [← h]

theorem fricke_derivWeierstrassP_coordinate (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (z : ℂ) :
    (basePeriodPair (frickeParameter τ ell)).derivWeierstrassP
        ((-1 / (τ : ℂ)) * z) =
      -(τ : ℂ) ^ 3 *
        (quotientPeriodPair τ ell none).derivWeierstrassP z := by
  have h := indexed_derivWeierstrassP_scale τ ell none z
  change (quotientPeriodPair τ ell none).derivWeierstrassP z =
    (-1 / (τ : ℂ)) ^ 3 *
      (basePeriodPair (frickeParameter τ ell)).derivWeierstrassP
        ((-1 / (τ : ℂ)) * z) at h
  have factor : (-1 / (τ : ℂ)) ^ 3 * (-(τ : ℂ) ^ 3) = 1 := by
    field_simp [τ.ne_zero]
  calc
    _ = ((-1 / (τ : ℂ)) ^ 3 * (-(τ : ℂ) ^ 3)) *
        (basePeriodPair (frickeParameter τ ell)).derivWeierstrassP
          ((-1 / (τ : ℂ)) * z) := by rw [factor]; ring
    _ = -(τ : ℂ) ^ 3 *
        ((-1 / (τ : ℂ)) ^ 3 *
          (basePeriodPair (frickeParameter τ ell)).derivWeierstrassP
            ((-1 / (τ : ℂ)) * z)) := by ring
    _ = _ := by rw [← h]

end Cryptopals.SEAComplexWeierstrassScaling
