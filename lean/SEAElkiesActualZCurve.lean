import SEAElkiesInvariantCurveEquation

set_option autoImplicit false

/-! Put both normalized invariant-coordinate units into the original
Laurent parameter, and verify the actual short Weierstrass equation. -/
namespace Cryptopals.SEAElkiesActualZCurve

open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation

theorem normalized_z_coordinates_on_curve
    {F : Type*} [Field F] (a b : F) (B C : LaurentSeries F)
    (curve : C ^ 2 = B ^ 3 +
      HahnSeries.C a * (HahnSeries.single 1 1 : LaurentSeries F) ^ 4 * B +
      HahnSeries.C b * (HahnSeries.single 1 1 : LaurentSeries F) ^ 6) :
    (-(HahnSeries.single (-3) 1 * C)) ^ 2 =
      (HahnSeries.single (-2) 1 * B) ^ 3 +
        HahnSeries.C a * (HahnSeries.single (-2) 1 * B) + HahnSeries.C b := by
  have hcube : (HahnSeries.single (-3) (1 : F) : LaurentSeries F) ^ 2 =
      (HahnSeries.single (-2) 1 : LaurentSeries F) ^ 3 := by
    simp [HahnSeries.single_pow]
  have hlinear :
      (HahnSeries.single (-3) (1 : F) : LaurentSeries F) ^ 2 *
        (HahnSeries.single 1 1 : LaurentSeries F) ^ 4 =
      HahnSeries.single (-2) 1 := by
    simp [HahnSeries.single_pow, HahnSeries.single_mul_single]
  have hconstant :
      (HahnSeries.single (-3) (1 : F) : LaurentSeries F) ^ 2 *
        (HahnSeries.single 1 1 : LaurentSeries F) ^ 6 = 1 := by
    simp [HahnSeries.single_pow, HahnSeries.single_mul_single]
  calc
    (-(HahnSeries.single (-3) 1 * C)) ^ 2 =
        (HahnSeries.single (-3) 1 : LaurentSeries F) ^ 2 * C ^ 2 := by ring
    _ = (HahnSeries.single (-3) 1 : LaurentSeries F) ^ 2 *
        (B ^ 3 + HahnSeries.C a *
          (HahnSeries.single 1 1 : LaurentSeries F) ^ 4 * B +
          HahnSeries.C b *
            (HahnSeries.single 1 1 : LaurentSeries F) ^ 6) := by rw [curve]
    _ = (HahnSeries.single (-2) 1 * B) ^ 3 +
          HahnSeries.C a * (HahnSeries.single (-2) 1 * B) +
          HahnSeries.C b := by
        calc
          _ = (HahnSeries.single (-3) 1 : LaurentSeries F) ^ 2 * B ^ 3 +
                HahnSeries.C a *
                  ((HahnSeries.single (-3) 1 : LaurentSeries F) ^ 2 *
                    (HahnSeries.single 1 1 : LaurentSeries F) ^ 4) * B +
                HahnSeries.C b *
                  ((HahnSeries.single (-3) 1 : LaurentSeries F) ^ 2 *
                    (HahnSeries.single 1 1 : LaurentSeries F) ^ 6) := by ring
          _ = (HahnSeries.single (-2) 1 : LaurentSeries F) ^ 3 * B ^ 3 +
                HahnSeries.C a * HahnSeries.single (-2) 1 * B +
                HahnSeries.C b := by rw [hlinear, hconstant, hcube]; ring
          _ = _ := by ring

theorem actual_z_coordinates_on_curve
    (p d : ℕ) [Fact (Nat.Prime p)] (a b : ZMod p) :
    let B := invariantXUnit a b (2 * d + 1) (by omega)
    let C := invariantYUnit a b (2 * d + 1) (by omega)
    (-(HahnSeries.single (-3) 1 * (C : LaurentSeries (ZMod p)))) ^ 2 =
      (HahnSeries.single (-2) 1 * (B : LaurentSeries (ZMod p))) ^ 3 +
        HahnSeries.C a *
          (HahnSeries.single (-2) 1 * (B : LaurentSeries (ZMod p))) +
        HahnSeries.C b := by
  dsimp only
  have eq := actual_invariant_power_series_curve a b (2 * d + 1) (by omega)
  dsimp only at eq
  have mapped := congrArg
    (fun q : PowerSeries (ZMod p) => (q : LaurentSeries (ZMod p))) eq
  have hcurve :
      (invariantYUnit a b (2 * d + 1) (by omega) :
        LaurentSeries (ZMod p)) ^ 2 =
      (invariantXUnit a b (2 * d + 1) (by omega) :
        LaurentSeries (ZMod p)) ^ 3 +
        HahnSeries.C a *
          (HahnSeries.single 1 1 : LaurentSeries (ZMod p)) ^ 4 *
          (invariantXUnit a b (2 * d + 1) (by omega) :
            LaurentSeries (ZMod p)) +
        HahnSeries.C b *
          (HahnSeries.single 1 1 : LaurentSeries (ZMod p)) ^ 6 := by
    simpa only [PowerSeries.coe_add, PowerSeries.coe_mul,
      PowerSeries.coe_pow, PowerSeries.coe_C, PowerSeries.coe_X] using mapped
  exact normalized_z_coordinates_on_curve a b _ _ hcurve

end Cryptopals.SEAElkiesActualZCurve
