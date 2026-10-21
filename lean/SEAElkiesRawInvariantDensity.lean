import SEAElkiesRawFormalParity
import Mathlib.RingTheory.PowerSeries.Derivative
import Mathlib.RingTheory.PowerSeries.Inverse

set_option autoImplicit false

/-! The invariant differential in the raw parameter `s=-x/y` has density
`1 + s u'(s)/(2u(s))`, where `w=s³u`. These are power-series identities
for TauCeti's actual formal solution. A later theorem must integrate this
density and transport to the invariant parameter of the SEA host. -/
namespace Cryptopals.SEAElkiesRawInvariantDensity

open SEAElkiesRawFormalEquation SEAElkiesRawFormalParity WeierstrassCurve

noncomputable def rawDensity {F : Type*} [Field F] (a b : F) : PowerSeries F :=
  let U := (shortFormalCurve a b).formalU
  1 + PowerSeries.C ((2 : F)⁻¹) * PowerSeries.X *
    PowerSeries.derivative U * U⁻¹

theorem raw_density_identity
    {F : Type*} [Field F] (a b : F) (h2 : (2 : F) ≠ 0) :
    let U := (shortFormalCurve a b).formalU
    (PowerSeries.C (2 : F) * U) * rawDensity a b =
      PowerSeries.C (2 : F) * U +
        PowerSeries.X * PowerSeries.derivative U := by
  dsimp only
  let U := (shortFormalCurve a b).formalU
  have hunit : PowerSeries.constantCoeff U ≠ 0 := by
    simp [U]
  have hinv : U * U⁻¹ = 1 := PowerSeries.mul_inv_cancel U hunit
  dsimp [rawDensity]
  rw [show (PowerSeries.C (2 : F) * U) *
      (1 + PowerSeries.C ((2 : F)⁻¹) * PowerSeries.X *
        PowerSeries.derivative U * U⁻¹) =
      PowerSeries.C (2 : F) * U +
        (PowerSeries.C (2 : F) * PowerSeries.C ((2 : F)⁻¹)) *
          (U * U⁻¹) * (PowerSeries.X * PowerSeries.derivative U) by ring]
  rw [← map_mul, mul_inv_cancel₀ h2, map_one, hinv, one_mul]
  simp [U]

theorem raw_density_constant
    {F : Type*} [Field F] (a b : F) :
    PowerSeries.constantCoeff (rawDensity a b) = 1 := by
  simp [rawDensity]

theorem raw_density_even
    {F : Type*} [Field F] (a b : F) :
    PowerSeries.rescale (-1 : F) (rawDensity a b) = rawDensity a b := by
  let U := (shortFormalCurve a b).formalU
  have heven : PowerSeries.rescale (-1 : F) U = U :=
    short_formal_u_even a b
  have hder : PowerSeries.rescale (-1 : F) (PowerSeries.derivative U) =
      -PowerSeries.derivative U := by
    ext n
    have hn := congrArg (PowerSeries.coeff (n + 1)) heven
    rw [PowerSeries.coeff_rescale] at hn
    simp only [PowerSeries.coeff_rescale, PowerSeries.coeff_derivative,
      map_neg]
    calc
      (-1 : F) ^ n * (PowerSeries.coeff (n + 1) U * ((n : F) + 1)) =
          -(((-1 : F) ^ (n + 1) * PowerSeries.coeff (n + 1) U) *
            ((n : F) + 1)) := by
              rw [pow_succ]; ring
      _ = -(PowerSeries.coeff (n + 1) U * ((n : F) + 1)) := by rw [hn]
  have hunit : PowerSeries.constantCoeff U ≠ 0 := by simp [U]
  have hinv : PowerSeries.rescale (-1 : F) U⁻¹ = U⁻¹ := by
    have hmul := congrArg (PowerSeries.rescale (-1 : F))
      (PowerSeries.mul_inv_cancel U hunit)
    rw [map_mul, map_one, heven] at hmul
    calc
      PowerSeries.rescale (-1 : F) U⁻¹ =
          (U⁻¹ * U) * PowerSeries.rescale (-1 : F) U⁻¹ := by
            rw [PowerSeries.inv_mul_cancel U hunit, one_mul]
      _ = U⁻¹ := by rw [mul_assoc, hmul, mul_one]
  have hC (c : F) : PowerSeries.rescale (-1 : F) (PowerSeries.C c) =
      PowerSeries.C c := by
    ext n
    by_cases hn : n = 0 <;> simp [PowerSeries.coeff_rescale, PowerSeries.coeff_C, hn]
  change PowerSeries.rescale (-1 : F)
    (1 + PowerSeries.C ((2 : F)⁻¹) * PowerSeries.X *
      PowerSeries.derivative U * U⁻¹) =
    1 + PowerSeries.C ((2 : F)⁻¹) * PowerSeries.X *
      PowerSeries.derivative U * U⁻¹
  rw [map_add, map_one, map_mul, map_mul, map_mul,
    PowerSeries.rescale_neg_one_X, hder, hinv]
  rw [hC]
  ring

theorem raw_density_odd_coefficient_zero
    {F : Type*} [Field F] (a b : F) (n : ℕ)
    (h2 : (2 : F) ≠ 0) (hn : Odd n) :
    PowerSeries.coeff n (rawDensity a b) = 0 := by
  have heven := congrArg (PowerSeries.coeff n) (raw_density_even a b)
  rw [PowerSeries.coeff_rescale, hn.neg_one_pow] at heven
  have hzero : (2 : F) * PowerSeries.coeff n (rawDensity a b) = 0 := by
    rw [show (2 : F) * PowerSeries.coeff n (rawDensity a b) =
        PowerSeries.coeff n (rawDensity a b) -
          (-1 : F) * PowerSeries.coeff n (rawDensity a b) by ring]
    rw [heven, sub_self]
  exact (mul_eq_zero.mp hzero).resolve_left h2

end Cryptopals.SEAElkiesRawInvariantDensity
