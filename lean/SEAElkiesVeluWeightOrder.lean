import SEAElkiesActualYUnit
import SEAElkiesInvariantXLaurent
import Mathlib.Tactic

set_option autoImplicit false

/-! The rational coefficient multiplying the finite source differential
has one positive power of the invariant parameter. -/
namespace Cryptopals.SEAElkiesVeluWeightOrder

open SEAElkiesInvariantXLaurent

theorem normalized_weight_identity
    {K : Type*} [Field K] (z B C a u : K)
    (z_nonzero : z ≠ 0) (C_nonzero : C ≠ 0) :
    let X := z⁻¹ ^ 2 * B
    let Y := -(z⁻¹ ^ 3 * C)
    let S := B - u * z ^ 2
    (3 * X ^ 2 + a) / (Y * (X - u)) - 2 * Y / (X - u) ^ 2 =
      z * (-(3 * B ^ 2 + a * z ^ 4) / (C * S) + 2 * C / S ^ 2) := by
  dsimp only
  field_simp
  ring

theorem normalized_weight_regular
    {F : Type*} [Field F] (a u : F) (B C : PowerSeries F)
    (B_unit : PowerSeries.constantCoeff B ≠ 0)
    (C_unit : PowerSeries.constantCoeff C ≠ 0) :
    let z : LaurentSeries F := HahnSeries.single 1 1
    let X := z⁻¹ ^ 2 * (B : LaurentSeries F)
    let Y := -(z⁻¹ ^ 3 * (C : LaurentSeries F))
    ∃ V : PowerSeries F,
      (3 * X ^ 2 + HahnSeries.C a) /
          (Y * (X - HahnSeries.C u)) -
        2 * Y / (X - HahnSeries.C u) ^ 2 =
          z * (V : LaurentSeries F) := by
  dsimp only
  let z : LaurentSeries F := HahnSeries.single 1 1
  let S : PowerSeries F :=
    B - PowerSeries.C u * PowerSeries.X ^ 2
  let V : PowerSeries F :=
    -((PowerSeries.C (3 : F) * B ^ 2 +
        PowerSeries.C a * PowerSeries.X ^ 4) * C⁻¹ * S⁻¹) +
      PowerSeries.C (2 : F) * C * (S⁻¹) ^ 2
  have S_unit : PowerSeries.constantCoeff S ≠ 0 := by
    simpa [S] using B_unit
  have hS : (S : LaurentSeries F) =
      (B : LaurentSeries F) - HahnSeries.C u * z ^ 2 := by
    simp [S, z, PowerSeries.coe_sub, PowerSeries.coe_mul,
      PowerSeries.coe_pow]
  have hz : z ≠ 0 := by simp [z]
  have hc : (C : LaurentSeries F) ≠ 0 := by
    intro hzero
    have hcoeff := congrArg (fun q : LaurentSeries F => q.coeff 0) hzero
    simp [PowerSeries.coeff_coe,
      PowerSeries.coeff_zero_eq_constantCoeff_apply] at hcoeff
    exact C_unit hcoeff
  have hs : (S : LaurentSeries F) ≠ 0 := by
    intro hzero
    have hcoeff := congrArg (fun q : LaurentSeries F => q.coeff 0) hzero
    simp [PowerSeries.coeff_coe,
      PowerSeries.coeff_zero_eq_constantCoeff_apply] at hcoeff
    exact S_unit hcoeff
  have htwo : (HahnSeries.C (2 : F) : LaurentSeries F) = 2 := by
    rw [← LaurentSeries.algebraMap_apply]
    exact map_ofNat (algebraMap F (LaurentSeries F)) 2
  have hthree : (HahnSeries.C (3 : F) : LaurentSeries F) = 3 := by
    rw [← LaurentSeries.algebraMap_apply]
    exact map_ofNat (algebraMap F (LaurentSeries F)) 3
  refine ⟨V, ?_⟩
  have hweight := normalized_weight_identity z
    (B : LaurentSeries F) (C : LaurentSeries F)
    (HahnSeries.C a) (HahnSeries.C u) hz hc
  dsimp only at hweight
  rw [hweight]
  have hV : (V : LaurentSeries F) =
      -((3 * (B : LaurentSeries F) ^ 2 + HahnSeries.C a * z ^ 4) /
          ((C : LaurentSeries F) * (S : LaurentSeries F))) +
        2 * (C : LaurentSeries F) / (S : LaurentSeries F) ^ 2 := by
    simp only [V, PowerSeries.coe_add, PowerSeries.coe_neg,
      PowerSeries.coe_mul, PowerSeries.coe_pow, PowerSeries.coe_C,
      PowerSeries.coe_X, coe_inverse_unit C C_unit,
      coe_inverse_unit S S_unit]
    simp only [show (HahnSeries.single 1 (1 : F) : LaurentSeries F) = z from rfl]
    rw [htwo, hthree]
    field_simp [hc, hs]
  rw [hS] at hV
  rw [hV]
  simp only [z, neg_div]

end Cryptopals.SEAElkiesVeluWeightOrder
