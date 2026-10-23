import SEAEtaNormSupport59
import Mathlib.RingTheory.PowerSeries.Expand

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The exceptional conjugate has its proved Laurent phase. The full
integral norm therefore normalizes to the exact integer stream indexed
by the hosts' remainder-plus-ell*n rule. -/
namespace Cryptopals.SEAEtaIntegerNormalization59

open SEAEtaPhaseSeries59 SEAEtaIntegralNorm59 SEAEtaNormSupport59

theorem phase_index_zero_iff_mod (ell weight n : Nat) (positive : 0<ell) :
    phaseIndex ell weight n=0 ↔ n%ell=weight%ell := by
  have nonnegative := Int.emod_nonneg ((n:Int)-(weight:Int)) (by omega : (ell:Int)≠0)
  have zero : phaseIndex ell weight n=0 ↔ ((n:Int)-(weight:Int))%(ell:Int)=0 := by
    unfold phaseIndex
    omega
  calc
    _ ↔ (ell:Int) ∣ (n:Int)-(weight:Int) := zero.trans Int.dvd_iff_emod_eq_zero.symm
    _ ↔ (ell:Int) ∣ (weight:Int)-(n:Int) := dvd_sub_comm
    _ ↔ n ≡ weight [MOD ell] := Nat.modEq_iff_dvd.symm

noncomputable def normalizedSeries {R : Type*} [CommRing R] (ell weight : Nat)
    (P : PowerSeries R) : PowerSeries R :=
  PowerSeries.mk (fun n => PowerSeries.coeff (ell*n+weight%ell) P)

theorem phase_supported_expansion {R : Type*} [CommRing R]
    (ell weight : Nat) (positive : 0<ell) (P : PowerSeries R)
    (support : ∀ n, phaseIndex ell weight n≠0 → PowerSeries.coeff n P=0) :
    P=(PowerSeries.expand ell (Nat.ne_of_gt positive) (normalizedSeries ell weight P))*
      PowerSeries.X^(weight%ell) := by
  apply PowerSeries.ext
  intro n
  rw [PowerSeries.coeff_mul_X_pow']
  by_cases after : weight%ell≤n
  · rw [ite_eq_left after,PowerSeries.coeff_expand]
    by_cases divides : ell ∣ n-weight%ell
    · rw [ite_eq_left divides,normalizedSeries,PowerSeries.coeff_mk]
      have index : ell*((n-weight%ell)/ell)+weight%ell=n := by
        have cancel := Nat.mul_div_cancel' divides
        omega
      rw [index]
    · rw [ite_eq_right divides]
      apply support
      intro zero
      have same := (phase_index_zero_iff_mod ell weight n positive).mp zero
      apply divides
      apply (Nat.modEq_iff_dvd' after).mp
      change (weight%ell)%ell=n%ell
      rw [Nat.mod_mod,same]
  · rw [ite_eq_right after]
    apply support
    intro zero
    have same := (phase_index_zero_iff_mod ell weight n positive).mp zero
    have upper := Nat.mod_lt weight positive
    rw [Nat.mod_eq_of_lt (by omega : n<ell)] at same
    omega

noncomputable def exceptionalCleared (ell weight : Nat) (positive : 0<ell)
    (scale : Int) (reciprocal : PowerSeries Int) : PowerSeries Int :=
  ((PowerSeries.expand ell (Nat.ne_of_gt positive) reciprocal)*PowerSeries.X^((ell+1)*weight))*PowerSeries.C scale

theorem exceptional_phase_support (ell weight : Nat) (positive : 0<ell)
    (scale : Int) (reciprocal : PowerSeries Int) (n : Nat)
    (outside : phaseIndex ell weight n≠0) :
    PowerSeries.coeff n (exceptionalCleared ell weight positive scale reciprocal)=0 := by
  rw [exceptionalCleared,PowerSeries.coeff_mul_C,PowerSeries.coeff_mul_X_pow']
  by_cases after : (ell+1)*weight≤n
  · rw [ite_eq_left after,PowerSeries.coeff_expand]
    have indivisible : ¬ell ∣ n-(ell+1)*weight := by
      intro divides
      have same := (Nat.modEq_iff_dvd' after).mpr divides
      have shift : ((ell+1)*weight)%ell=weight%ell := by
        simp [Nat.add_mul,Nat.add_mod]
      apply outside
      apply (phase_index_zero_iff_mod ell weight n positive).mpr
      exact same.symm.trans shift
    rw [ite_eq_right indivisible,zero_mul]
  · rw [ite_eq_right after,zero_mul]

theorem entire_integer_norm_normalized {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (scale : Int) (reciprocal : PowerSeries Int)
    (i : Nat) (within : i≤ell+1) :
    let coefficient := (fullNorm ell weight unit (exceptionalCleared ell weight positive scale reciprocal)).coeff (ell+1-i)
    coefficient=(PowerSeries.expand ell (Nat.ne_of_gt positive) (normalizedSeries ell (weight*i) coefficient))*
      PowerSeries.X^((weight*i)%ell) := by
  dsimp only
  apply phase_supported_expansion ell (weight*i) positive
  intro n outside
  exact integer_norm_phase_support zeta ell weight positive primitive unit _
    (exceptional_phase_support ell weight positive scale reciprocal) i n within outside

end Cryptopals.SEAEtaIntegerNormalization59
