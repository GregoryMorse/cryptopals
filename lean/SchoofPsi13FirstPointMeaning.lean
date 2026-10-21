import SchoofPsi13PowerBridge
import SchoofPsi13ScanBaseCross

/-! The first checked scan coordinates denote the actual Frobenius of
    the generic thirteenth-torsion point. -/
namespace Cryptopals.SchoofPsi13FirstPointMeaning

open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntegerCertificate

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

private theorem odd_power_via_square {K : Type*} [CommMonoid K]
    (y : K) (n : ℕ) : y ^ (2 * n + 1) = (y * y) ^ n * y := by
  simp [pow_add, pow_mul, pow_two]

theorem first_x_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (13 : ℤ)).map hom).eval x = 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi13ScanData.firstX =
      x ^ field := by
  have hx := Cryptopals.SchoofPsi13PowerBridge.x_frobenius_at_classical_root
    hom x root
  rw [← Cryptopals.SchoofPsi13ScanBaseCross.first_x_matches_checked_ladder]
    at hx
  change Cryptopals.SchoofPsi13PowerCompute.denote hom x
    Cryptopals.SchoofPsi13ScanData.firstXPower = x ^ field at hx
  have shape : Cryptopals.SchoofPsi13ScanData.firstX =
      ⟨Cryptopals.SchoofPsi13ScanData.firstXPower, []⟩ := by rfl
  rw [shape]
  change (fromCoefficients (castCoefficients field
    Cryptopals.SchoofPsi13ScanData.firstXPower)).eval₂ hom x +
    (fromCoefficients (castCoefficients field ([] : List Int))).eval₂ hom x * y =
      x ^ field
  have empty :
      (fromCoefficients (castCoefficients field ([] : List Int))).eval₂ hom x =
        0 := by simp [castCoefficients, fromCoefficients_empty]
  rw [empty, zero_mul, add_zero]
  simpa only [Cryptopals.SchoofPsi13PowerCompute.denote] using hx

theorem first_y_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (13 : ℤ)).map hom).eval x = 0)
    (curve : y * y =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) :
    integerPairAt field hom x y Cryptopals.SchoofPsi13ScanData.firstY =
      y ^ field := by
  have multiplier :=
    Cryptopals.SchoofPsi13PowerBridge.yratio_frobenius_at_classical_root
      hom x root
  rw [← Cryptopals.SchoofPsi13ScanBaseCross.first_y_matches_checked_ladder]
    at multiplier
  change Cryptopals.SchoofPsi13PowerCompute.denote hom x
    Cryptopals.SchoofPsi13ScanData.firstYMultiplier =
      (x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) ^ ((field - 1) / 2) at multiplier
  have odd : field = 2 * ((field - 1) / 2) + 1 := by decide
  have yPower : y ^ field = (y * y) ^ ((field - 1) / 2) * y := by
    conv_lhs => rw [odd]
    exact odd_power_via_square y _
  rw [yPower, curve]
  have shape : Cryptopals.SchoofPsi13ScanData.firstY =
      ⟨[], Cryptopals.SchoofPsi13ScanData.firstYMultiplier⟩ := by rfl
  rw [shape]
  change (fromCoefficients (castCoefficients field ([] : List Int))).eval₂ hom x +
    (fromCoefficients (castCoefficients field
      Cryptopals.SchoofPsi13ScanData.firstYMultiplier)).eval₂ hom x * y =
        (x ^ 3 + hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field)) ^ ((field - 1) / 2) * y
  have empty :
      (fromCoefficients (castCoefficients field ([] : List Int))).eval₂ hom x =
        0 := by simp [castCoefficients, fromCoefficients_empty]
  rw [empty, zero_add]
  exact congrArg (fun v : K => v * y) multiplier

theorem first_z_is_one
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K) :
    integerPairAt field hom x y Cryptopals.SchoofPsi13ScanData.firstZ = 1 := by
  simp [Cryptopals.SchoofPsi13ScanData.firstZ, integerPairAt,
    castCoefficients, fromCoefficients_cons, fromCoefficients_empty]

end Cryptopals.SchoofPsi13FirstPointMeaning
