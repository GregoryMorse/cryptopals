import SchoofPsi11SecondPowerBridge

/-! The checked second-power arrays are the actual second Frobenius
    coordinates of the generic eleventh-torsion point. -/
namespace Cryptopals.SchoofPsi11SecondPointMeaning

open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntegerCertificate

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem second_x_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11ScanData.secondX =
      x ^ (field * field) := by
  have hx :=
    Cryptopals.SchoofPsi11SecondPowerBridge.second_x_at_classical_root
      hom x root
  have shape : Cryptopals.SchoofPsi11ScanData.secondX =
      ⟨Cryptopals.SchoofPsi11ScanData.secondXPower, []⟩ := by rfl
  rw [shape]
  change (fromCoefficients (castCoefficients field
    Cryptopals.SchoofPsi11ScanData.secondXPower)).eval₂ hom x +
    (fromCoefficients (castCoefficients field ([] : List Int))).eval₂ hom x * y =
      x ^ (field * field)
  have empty :
      (fromCoefficients (castCoefficients field ([] : List Int))).eval₂ hom x =
        0 := by simp [castCoefficients, fromCoefficients_empty]
  rw [empty, zero_mul, add_zero]
  simpa only [Cryptopals.SchoofPsi11PowerCompute.denote] using hx

theorem second_y_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0)
    (curve : y * y =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11ScanData.secondY =
      y ^ (field * field) := by
  let cubic := x ^ 3 + hom (-95051 : ZMod field) * x +
    hom (11279326 : ZMod field)
  let n := (field - 1) / 2
  let m := (field * field - 1) / 2
  have multiplier :=
    Cryptopals.SchoofPsi11SecondPowerBridge.second_y_multiplier_at_classical_root
      hom x root
  change Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanData.secondYMultiplier =
        cubic ^ n * (cubic ^ n) ^ field at multiplier
  have exponent : n + n * field = m := by decide
  have multiplierSimplified :
      Cryptopals.SchoofPsi11PowerCompute.denote hom x
        Cryptopals.SchoofPsi11ScanData.secondYMultiplier = cubic ^ m := by
    rw [multiplier]
    rw [← pow_mul, ← pow_add, exponent]
  have odd : field * field = 2 * m + 1 := by decide
  have yPower : y ^ (field * field) = (y * y) ^ m * y := by
    conv_lhs => rw [odd]
    simp [pow_add, pow_mul, pow_two]
  rw [yPower, curve]
  have shape : Cryptopals.SchoofPsi11ScanData.secondY =
      ⟨[], Cryptopals.SchoofPsi11ScanData.secondYMultiplier⟩ := by rfl
  rw [shape]
  change (fromCoefficients (castCoefficients field ([] : List Int))).eval₂ hom x +
    (fromCoefficients (castCoefficients field
      Cryptopals.SchoofPsi11ScanData.secondYMultiplier)).eval₂ hom x * y =
        cubic ^ m * y
  have empty :
      (fromCoefficients (castCoefficients field ([] : List Int))).eval₂ hom x =
        0 := by simp [castCoefficients, fromCoefficients_empty]
  rw [empty, zero_add]
  exact congrArg (fun v : K => v * y) multiplierSimplified

theorem second_z_is_one
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11ScanData.secondZ = 1 := by
  simp [Cryptopals.SchoofPsi11ScanData.secondZ, integerPairAt,
    castCoefficients, fromCoefficients_cons, fromCoefficients_empty]

end Cryptopals.SchoofPsi11SecondPointMeaning
