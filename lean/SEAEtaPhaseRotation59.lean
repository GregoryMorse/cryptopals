import SEAEtaPhaseSeries59
import SEANormCoefficientAlgebra59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! Rotation of the actual ordinary conjugates under t -> zeta*t,
including wraparound and the Laurent pole phase. -/
namespace Cryptopals.SEAEtaPhaseRotation59

open SEAEtaPhaseSeries59

noncomputable def rotateIndex (ell : Nat) (positive : 0<ell) : Fin ell ≃ Fin ell :=
  let step : Fin ell → Fin ell := fun i => ⟨(i.val+1)%ell,Nat.mod_lt _ positive⟩
  Equiv.ofBijective step ((Fintype.bijective_iff_injective_and_card step).mpr ⟨by
    intro i j equal
    have congruence : i.val+1 ≡ j.val+1 [MOD ell] := congrArg Fin.val equal
    have cancelled := Nat.ModEq.add_right_cancel' 1 congruence
    apply Fin.ext
    simpa only [Nat.ModEq,Nat.mod_eq_of_lt i.isLt,Nat.mod_eq_of_lt j.isLt] using cancelled,
    rfl⟩)

theorem rotate_index_value (ell : Nat) (positive : 0<ell) (i : Fin ell) :
    (rotateIndex ell positive i).val=(i.val+1)%ell := rfl

theorem cyclic_power_mod {G : Type*} [Monoid G] (x : G) (ell n : Nat) (cyclic : x^ell=1) :
    x^(n%ell)=x^n := by
  symm
  calc
    x^n=x^(n%ell+ell*(n/ell)) := by rw [Nat.mod_add_div]
    _=x^(n%ell) := by rw [pow_add,pow_mul,cyclic,one_pow,mul_one]

theorem cleared_twist_rescale {F : Type*} [Field F] (zeta : Fˣ) (ell weight : Nat)
    (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (coefficients : Nat → Int) (i : Fin ell) :
    PowerSeries.rescale (zeta:F) (clearedTwist zeta weight i.val coefficients) =
      PowerSeries.C ((zeta:F)^weight) *
        clearedTwist zeta weight (rotateIndex ell positive i).val coefficients := by
  apply PowerSeries.ext
  intro n
  simp only [PowerSeries.coeff_rescale,clearedTwist,PowerSeries.coeff_mk,PowerSeries.coeff_C_mul]
  let exponent : Int := (n:Int)-(weight:Int)
  have cyclic : (zeta^exponent)^ell=1 := by
    rw [← zpow_natCast,← zpow_mul,mul_comm,zpow_mul,zpow_natCast,primitive.pow_eq_one,one_zpow]
  have shifted : zeta^n*(zeta^exponent)^i.val=zeta^weight*(zeta^exponent)^(i.val+1) := by
    simp only [← zpow_natCast,← zpow_mul,← zpow_add]
    congr 1
    push_cast
    dsimp only [exponent]
    ring
  have phase : ((zeta:F)^n)*((zeta^exponent:Fˣ):F)^i.val =
      (zeta:F)^weight*((zeta^exponent:Fˣ):F)^(rotateIndex ell positive i).val := by
    rw [rotate_index_value]
    have reduced := cyclic_power_mod (zeta^exponent) ell (i.val+1) cyclic
    have value := congrArg (fun unit : Fˣ => (unit:F)) (shifted.trans (congrArg (fun u => zeta^weight*u) reduced.symm))
    simpa only [Units.val_mul,Units.val_pow_eq_pow_val] using value
  change (zeta:F)^n * (((zeta^exponent:Fˣ):F)^i.val*(coefficients n:F)) = _
  rw [← mul_assoc,phase,mul_assoc]

theorem exceptional_rescale_of_phase_support {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (extra : PowerSeries Int)
    (support : ∀ n, phaseIndex ell weight n≠0 → PowerSeries.coeff n extra=0) :
    PowerSeries.rescale (zeta:F) ((PowerSeries.map (Int.castRingHom F)) extra) =
      PowerSeries.C ((zeta:F)^weight) * (PowerSeries.map (Int.castRingHom F)) extra := by
  apply PowerSeries.ext
  intro n
  simp only [PowerSeries.coeff_rescale,PowerSeries.coeff_C_mul,PowerSeries.coeff_map]
  by_cases phaseZero : phaseIndex ell weight n=0
  · have unity : zeta^((n:Int)-(weight:Int))=1 := by
      rw [← phase_zpow zeta ell weight n positive primitive,phaseZero,pow_zero]
    rw [zpow_sub,zpow_natCast,zpow_natCast] at unity
    have same := congrArg (fun unit : Fˣ => (unit:F)) (div_eq_one.mp unity)
    simpa only [Units.val_pow_eq_pow_val] using congrArg
      (fun r : F => r * (Int.castRingHom F) (PowerSeries.coeff n extra)) same
  · rw [support n phaseZero,map_zero,mul_zero,mul_zero]

end Cryptopals.SEAEtaPhaseRotation59
