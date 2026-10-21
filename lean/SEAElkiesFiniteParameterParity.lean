import SEAElkiesFiniteInvariantParameter

set_option autoImplicit false

/-! The bounded invariant parameter is odd on a short curve; its formal
compositional inverse therefore retains oddness. -/
namespace Cryptopals.SEAElkiesFiniteParameterParity

open SEAElkiesFiniteInvariantParameter
open SEAElkiesRawFormalEquation SEAElkiesRawFormalParity

theorem inverse_parameter_odd
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    PowerSeries.rescale (-1 : F)
        (inverseFiniteParameter a b limit positive) =
      -(inverseFiniteParameter a b limit positive) := by
  let P := finiteInvariantParameter a b limit
  let Q := inverseFiniteParameter a b limit positive
  let S : PowerSeries F := (-1 : F) • PowerSeries.X
  let R : PowerSeries F := PowerSeries.subst S Q
  have hP0 : PowerSeries.constantCoeff P = 0 :=
    finite_parameter_constant a b limit
  have hP1 : IsUnit (PowerSeries.coeff 1 P) := by
    rw [finite_parameter_linear a b limit positive]
    exact isUnit_one
  have hQ0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hQ : PowerSeries.HasSubst Q :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hQ0
  have hS0 : PowerSeries.constantCoeff S = 0 := by simp [S]
  have hS : PowerSeries.HasSubst S :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hS0
  have hPQ : PowerSeries.subst Q P = PowerSeries.X :=
    finite_parameter_inverse_right a b limit positive
  have hPOdd : PowerSeries.subst S P = -P := by
    simpa only [PowerSeries.rescale_eq_subst] using
      (finite_parameter_odd a b limit h2)
  have hR0 : PowerSeries.constantCoeff R = 0 :=
    PowerSeries.constantCoeff_subst_eq_zero hS0 Q hQ0
  have hR : PowerSeries.HasSubst R :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hR0
  have hPR : PowerSeries.subst R P = S := by
    change PowerSeries.subst (PowerSeries.subst S Q) P = S
    rw [← PowerSeries.subst_comp_subst_apply hQ hS P,
      hPQ, PowerSeries.subst_X hS]
  have hSubZero : PowerSeries.subst R (0 : PowerSeries F) = 0 := by
    rw [← PowerSeries.coe_substAlgHom hR]
    exact map_zero _
  have hSR : PowerSeries.subst R S = -R := by
    dsimp [S]
    rw [neg_one_smul, ← zero_sub PowerSeries.X,
      PowerSeries.subst_sub hR]
    rw [hSubZero, PowerSeries.subst_X hR]
    ring
  have hSubNeg : PowerSeries.subst R (-P) =
      -PowerSeries.subst R P := by
    have h := PowerSeries.subst_sub hR (0 : PowerSeries F) P
    simpa [hSubZero] using h
  have hMinusR0 : PowerSeries.constantCoeff (-R) = 0 := by
    simp [hR0]
  have hMinusR : PowerSeries.HasSubst (-R) :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hMinusR0
  have hPMinusR : PowerSeries.subst (-R) P = PowerSeries.X := by
    calc
      _ = PowerSeries.subst (PowerSeries.subst R S) P := by rw [hSR]
      _ = PowerSeries.subst R (PowerSeries.subst S P) :=
        (PowerSeries.subst_comp_subst_apply hS hR P).symm
      _ = -PowerSeries.subst R P := by rw [hPOdd, hSubNeg]
      _ = -S := by rw [hPR]
      _ = PowerSeries.X := by simp [S]
  have hUnique : -R = Q := by
    exact PowerSeries.eq_substInvOfIsUnit_of_subst_eq_X
      P hP0 hP1 hMinusR hPMinusR
  rw [PowerSeries.rescale_eq_subst]
  change R = -Q
  exact neg_eq_iff_eq_neg.mp hUnique

theorem reparameterized_raw_unit_even
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    let Q := inverseFiniteParameter a b limit positive
    let U := (shortFormalCurve a b).formalU
    PowerSeries.rescale (-1 : F) (PowerSeries.subst Q U) =
      PowerSeries.subst Q U := by
  dsimp only
  let Q := inverseFiniteParameter a b limit positive
  let U := (shortFormalCurve a b).formalU
  let S : PowerSeries F := (-1 : F) • PowerSeries.X
  have hQ0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hQ : PowerSeries.HasSubst Q :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hQ0
  have hS0 : PowerSeries.constantCoeff S = 0 := by simp [S]
  have hS : PowerSeries.HasSubst S :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hS0
  have hSQ : PowerSeries.subst S Q = -Q := by
    simpa only [PowerSeries.rescale_eq_subst] using
      (inverse_parameter_odd a b limit h2 positive)
  have hSubZero : PowerSeries.subst Q (0 : PowerSeries F) = 0 := by
    rw [← PowerSeries.coe_substAlgHom hQ]
    exact map_zero _
  have hQS : PowerSeries.subst Q S = -Q := by
    dsimp [S]
    rw [neg_one_smul, ← zero_sub PowerSeries.X,
      PowerSeries.subst_sub hQ, hSubZero, PowerSeries.subst_X hQ]
    ring
  have hUEven : PowerSeries.subst S U = U := by
    simpa only [PowerSeries.rescale_eq_subst] using
      (short_formal_u_even a b)
  calc
    PowerSeries.rescale (-1 : F) (PowerSeries.subst Q U) =
        PowerSeries.subst S (PowerSeries.subst Q U) := by
          rw [PowerSeries.rescale_eq_subst]
    _ = PowerSeries.subst (PowerSeries.subst S Q) U :=
      PowerSeries.subst_comp_subst_apply hQ hS U
    _ = PowerSeries.subst (-Q) U := by rw [hSQ]
    _ = PowerSeries.subst (PowerSeries.subst Q S) U := by rw [hQS]
    _ = PowerSeries.subst Q (PowerSeries.subst S U) :=
      (PowerSeries.subst_comp_subst_apply hS hQ U).symm
    _ = PowerSeries.subst Q U := by rw [hUEven]

end Cryptopals.SEAElkiesFiniteParameterParity
