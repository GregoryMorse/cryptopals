import SEACyclotomicNorm59
import SEAEtaConjugates

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! Split an entire integer coefficient stream by the phase of its
Laurent exponent. Evaluation at a root of unity is the actual twisted
power series; the integral cyclic resultant therefore covers every cell. -/
namespace Cryptopals.SEAEtaPhaseSeries59

open Polynomial SEACyclotomicNorm59

def phaseIndex (ell weight n : Nat) : Nat := (((n : Int)-(weight : Int)) % (ell : Int)).toNat

def residueSeries (ell weight : Nat) (coefficients : Nat → Int) (r : Fin ell) : PowerSeries Int :=
  PowerSeries.mk (fun n => if phaseIndex ell weight n=r.val then coefficients n else 0)

theorem phase_index_lt (ell weight n : Nat) (positive : 0<ell) : phaseIndex ell weight n<ell := by
  have nonnegative := Int.emod_nonneg ((n:Int)-(weight:Int)) (by omega : (ell:Int)≠0)
  have upper := Int.emod_lt_of_pos ((n:Int)-(weight:Int)) (by omega : 0<(ell:Int))
  unfold phaseIndex
  omega

theorem phase_zpow {F : Type*} [Field F] (zeta : Fˣ) (ell weight n : Nat)
    (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell) :
    zeta^(phaseIndex ell weight n)=zeta^((n:Int)-(weight:Int)) := by
  let exponent : Int := (n:Int)-(weight:Int)
  have nonnegative : 0≤exponent%(ell:Int) := Int.emod_nonneg _ (by omega)
  have representative : (phaseIndex ell weight n : Int)=exponent%(ell:Int) :=
    Int.toNat_of_nonneg nonnegative
  rw [← zpow_natCast,representative]
  symm
  calc
    _ = zeta^(exponent%(ell:Int)+(ell:Int)*(exponent/(ell:Int))) := by rw [Int.emod_add_mul_ediv]
    _ = _ := by rw [zpow_add,zpow_mul,zpow_natCast,primitive.pow_eq_one,one_zpow,mul_one]

theorem phase_power {F : Type*} [Field F] (zeta : Fˣ) (ell weight n r : Nat)
    (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell) :
    ((zeta^r : Fˣ) : F)^(phaseIndex ell weight n) =
      ((zeta^((n:Int)-(weight:Int)) : Fˣ) : F)^r := by
  have equal : (zeta^r)^(phaseIndex ell weight n) = (zeta^((n:Int)-(weight:Int)))^r := by
    rw [← pow_mul,Nat.mul_comm,pow_mul,phase_zpow zeta ell weight n positive primitive]
  exact congrArg (fun unit : Fˣ => (unit:F)) equal

noncomputable def clearedTwist {F : Type*} [Field F] (zeta : Fˣ) (weight r : Nat)
    (coefficients : Nat → Int) : PowerSeries F :=
  PowerSeries.mk (fun n => ((zeta^((n:Int)-(weight:Int)) : Fˣ) : F)^r * (coefficients n : F))

theorem residue_evaluation {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (coefficients : Nat → Int) (i : Fin ell) :
    (cyclicElement ell (residueSeries ell weight coefficients)).eval₂
      (PowerSeries.map (Int.castRingHom F)) (PowerSeries.C ((zeta^i.val : Fˣ) : F)) =
        clearedTwist zeta weight i.val coefficients := by
  classical
  rw [cyclic_element_evaluation]
  apply PowerSeries.ext
  intro n
  have constantPower (r : Nat) : (PowerSeries.C ((zeta^i.val : Fˣ) : F))^r =
      PowerSeries.C (((zeta^i.val : Fˣ) : F)^r) := (map_pow _ _ _).symm
  simp_rw [constantPower]
  simp only [map_sum,PowerSeries.coeff_mul_C,PowerSeries.coeff_map,residueSeries,
    PowerSeries.coeff_mk,clearedTwist]
  let chosen : Fin ell := ⟨phaseIndex ell weight n,phase_index_lt ell weight n positive⟩
  rw [Finset.sum_eq_single chosen]
  · simp only [chosen,ite_true]
    rw [phase_power zeta ell weight n i.val positive primitive,mul_comm]
    rfl
  · intro r _ different
    have unequal : phaseIndex ell weight n≠r.val := by
      intro same
      apply different
      exact Fin.ext same.symm
    simp [unequal]
  · simp

theorem cleared_norm_integral {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (coefficients : Nat → Int) :
    (cyclicNorm ell (residueSeries ell weight coefficients)).map (PowerSeries.map (Int.castRingHom F)) =
      ∏ i : Fin ell, (X-C (clearedTwist zeta weight i.val coefficients)) := by
  have root : IsPrimitiveRoot (PowerSeries.C (zeta:F)) ell :=
    (IsPrimitiveRoot.coe_units_iff.mpr primitive).map_of_injective PowerSeries.C_injective
  have product := cyclic_norm_product ell positive (residueSeries ell weight coefficients)
    (PowerSeries.map (Int.castRingHom F)) (PowerSeries.C (zeta:F)) root
  rw [product]
  apply Finset.prod_congr rfl
  intro i _
  congr 1
  rw [← cyclic_element_evaluation]
  have constant : (PowerSeries.C (zeta:F))^i.val = PowerSeries.C ((zeta^i.val : Fˣ) : F) := by
    simp only [← map_pow,Units.val_pow_eq_pow_val]
  rw [constant,residue_evaluation zeta ell weight positive primitive coefficients i]

end Cryptopals.SEAEtaPhaseSeries59
