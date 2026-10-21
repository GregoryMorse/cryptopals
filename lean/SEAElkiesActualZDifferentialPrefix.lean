import SEAElkiesActualInvariantDifferential
import SEAElkiesActualFunctionFieldLift
import SEAElkiesLaurentDerivative
import Mathlib.Tactic

set_option autoImplicit false

/-! The actual source curve has a finite invariant-parameter approximation.
The resulting derivative identity is asserted at the exact justified prefix,
not as a false equality of infinite Laurent series. -/
namespace Cryptopals.SEAElkiesActualZDifferentialPrefix

open SEAElkiesActualFunctionFieldLift SEAElkiesInvariantXUnit
open SEAElkiesInvariantCurveEquation
open SEAElkiesActualInvariantDifferential

theorem normalized_residual
    {F : Type*} [Field F] (B C : PowerSeries F) :
    LaurentSeries.derivative F
        (HahnSeries.single (-2) 1 * (B : LaurentSeries F)) -
      2 * (-(HahnSeries.single (-3) 1 * (C : LaurentSeries F))) =
    HahnSeries.single (-3) 1 *
      ((PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C :
        PowerSeries F) : LaurentSeries F) := by
  rw [SEAElkiesLaurentDerivative.derivative_single_mul,
    SEAElkiesLaurentDerivative.derivative_coe_power_series]
  simp only [PowerSeries.coe_add, PowerSeries.coe_sub,
    PowerSeries.coe_mul, PowerSeries.coe_X]
  have hx :
      (HahnSeries.single (-3) (Int.cast (-2 : ℤ) : F) : LaurentSeries F) =
      -2 * HahnSeries.single (-3) 1 := by
    simp only [Int.cast_neg, Int.cast_ofNat, HahnSeries.single_neg,
      neg_mul, neg_inj]
    rw [show (2 : F) = 1 + 1 by ring, HahnSeries.single_add]
    ring
  rw [show (-2 : ℤ) - 1 = -3 by omega, hx]
  have hs :
      (HahnSeries.single (-2) (1 : F) : LaurentSeries F) =
      HahnSeries.single (-3) 1 * HahnSeries.single 1 1 := by
    simp [HahnSeries.single_mul_single]
  rw [hs]
  have hc2 : ((2 : PowerSeries F) : LaurentSeries F) = 2 := by
    exact map_ofNat (HahnSeries.ofPowerSeries ℤ F) 2
  rw [hc2]
  ring

theorem actual_source_differential_prefix
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) (n : ℕ) (within : n < 2 * d + 1) :
    (LaurentSeries.derivative (ZMod p) (sourceX p d a b) -
      2 * sourceY p d a b).coeff ((n : ℤ) - 3) = 0 := by
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  have hprefix := actual_invariant_zmod_differential_prefix
    p d degree bound a b n within
  dsimp only at hprefix
  have hzero : PowerSeries.coeff n
      (PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C) = 0 := by
    have heq :
        PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C =
          (PowerSeries.X * PowerSeries.derivative B -
            PowerSeries.C (2 : ZMod p) * B) -
            (-(PowerSeries.C (2 : ZMod p) * C)) := by
      simp only [map_ofNat]
      ring
    rw [heq, map_sub, hprefix, sub_self]
  have hres := normalized_residual B C
  change (LaurentSeries.derivative (ZMod p) (sourceX p d a b) -
    2 * sourceY p d a b) = _ at hres
  have hcoeff (R : PowerSeries (ZMod p)) :
      (HahnSeries.single (-3) 1 * (R : LaurentSeries (ZMod p))).coeff
          ((n : ℤ) - 3) = PowerSeries.coeff n R := by
    rw [HahnSeries.coeff_single_mul]
    have hn : (n : ℤ) - 3 - (-3) = n := by omega
    rw [hn]
    simp [PowerSeries.coeff_coe]
  rw [hres, hcoeff]
  exact hzero

theorem actual_source_residual_divisible
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) :
    let B := invariantXUnit a b (2 * d + 1) (by omega)
    let C := invariantYUnit a b (2 * d + 1) (by omega)
    (PowerSeries.X : PowerSeries (ZMod p)) ^ (2 * d + 1) ∣
      PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C := by
  dsimp only
  apply PowerSeries.X_pow_dvd_iff.mpr
  intro n hn
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  have hprefix := actual_invariant_zmod_differential_prefix
    p d degree bound a b n hn
  dsimp only at hprefix
  have heq :
      PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C =
        (PowerSeries.X * PowerSeries.derivative B -
          PowerSeries.C (2 : ZMod p) * B) -
          (-(PowerSeries.C (2 : ZMod p) * C)) := by
    simp only [map_ofNat]
    ring
  rw [heq, map_sub, hprefix, sub_self]

end Cryptopals.SEAElkiesActualZDifferentialPrefix
