import SEAEtaIntegralNorm59
import SEAEtaPhaseRotation59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The complete norm's Laurent phase is proved from rotation of the
actual conjugates. Its integer coefficient stream is supported precisely
in the required congruence class; no sampled zero coefficients are used. -/
namespace Cryptopals.SEAEtaNormSupport59

open SEAEtaNewton SEAEtaPhaseSeries59 SEAEtaPhaseRotation59 SEAEtaIntegralNorm59
open SEANormCoefficientAlgebra59

theorem norm_coefficient_rescale {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (extra : PowerSeries Int)
    (support : ∀ n, phaseIndex ell weight n≠0 → PowerSeries.coeff n extra=0)
    (i : Nat) (within : i≤ell+1) :
    PowerSeries.rescale (zeta:F) (normCoeff (clearedRoots zeta ell weight unit extra) i) =
      PowerSeries.C ((zeta:F)^(weight*i))*normCoeff (clearedRoots zeta ell weight unit extra) i := by
  classical
  let roots := clearedRoots zeta ell weight unit extra
  let e : Option (Fin ell) ≃ Option (Fin ell) := Equiv.optionCongr (rotateIndex ell positive)
  have bound : i≤Fintype.card (Option (Fin ell)) := by simpa using within
  have step : (fun r => PowerSeries.rescale (zeta:F) (roots r)) =
      fun r => PowerSeries.C ((zeta:F)^weight)*roots (e r) := by
    funext r
    cases r with
    | none => exact exceptional_rescale_of_phase_support zeta ell weight positive primitive extra support
    | some r => exact cleared_twist_rescale zeta ell weight positive primitive unit r
  rw [norm_coefficient_map _ roots i bound,step,norm_coefficient_scale,
    norm_coefficient_equiv e roots i bound,← map_pow,← pow_mul]

theorem norm_coefficient_phase_support {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (extra : PowerSeries Int)
    (support : ∀ n, phaseIndex ell weight n≠0 → PowerSeries.coeff n extra=0)
    (i n : Nat) (within : i≤ell+1) (outside : phaseIndex ell (weight*i) n≠0) :
    PowerSeries.coeff n (normCoeff (clearedRoots zeta ell weight unit extra) i)=0 := by
  have scaled := congrArg (PowerSeries.coeff n)
    (norm_coefficient_rescale zeta ell weight positive primitive unit extra support i within)
  simp only [PowerSeries.coeff_rescale,PowerSeries.coeff_C_mul] at scaled
  by_contra nonzero
  have same := mul_right_cancel₀ nonzero scaled
  have sameUnit : zeta^n=zeta^(weight*i) := Units.ext (by simpa only [Units.val_pow_eq_pow_val] using same)
  have unity : zeta^((n:Int)-(weight*i:Nat))=1 := by
    rw [zpow_sub,zpow_natCast,zpow_natCast,sameUnit,mul_inv_cancel]
  have divides := (primitive.zpow_eq_one_iff_dvd ((n:Int)-(weight*i:Nat))).mp unity
  apply outside
  unfold phaseIndex
  rw [Int.emod_eq_zero_of_dvd divides]
  rfl

theorem integer_norm_phase_support {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (extra : PowerSeries Int)
    (support : ∀ n, phaseIndex ell weight n≠0 → PowerSeries.coeff n extra=0)
    (i n : Nat) (within : i≤ell+1) (outside : phaseIndex ell (weight*i) n≠0) :
    PowerSeries.coeff n ((fullNorm ell weight unit extra).coeff (ell+1-i))=0 := by
  have zero := norm_coefficient_phase_support zeta ell weight positive primitive unit extra support i n within outside
  rw [every_norm_cell_integral zeta ell weight positive primitive unit extra i n within] at zero
  exact_mod_cast zero

end Cryptopals.SEAEtaNormSupport59
