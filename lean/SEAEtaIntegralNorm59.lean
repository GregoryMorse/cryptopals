import SEAEtaPhaseSeries59
import SEANormCoefficientAlgebra59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! The entire cleared eta norm, including the exceptional integer
series, has integral coefficients. Every Newton coefficient has an actual
integer power-series preimage, with no accepted-division premise. -/
namespace Cryptopals.SEAEtaIntegralNorm59

open Polynomial SEACyclotomicNorm59 SEAEtaPhaseSeries59 SEAEtaNewton

noncomputable def fullNorm (ell weight : Nat) (unit : Nat → Int)
    (exceptional : PowerSeries Int) : Polynomial (PowerSeries Int) :=
  (X-C exceptional)*cyclicNorm ell (residueSeries ell weight unit)

noncomputable def clearedRoots {F : Type*} [Field F] (zeta : Fˣ) (ell weight : Nat)
    (unit : Nat → Int) (exceptional : PowerSeries Int) : Option (Fin ell) → PowerSeries F
  | none => (PowerSeries.map (Int.castRingHom F)) exceptional
  | some i => clearedTwist zeta weight i.val unit

theorem full_norm_integral {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (exceptional : PowerSeries Int) :
    (fullNorm ell weight unit exceptional).map (PowerSeries.map (Int.castRingHom F)) =
      ∏ i : Option (Fin ell), (X-C (clearedRoots zeta ell weight unit exceptional i)) := by
  classical
  rw [Fintype.prod_option]
  simp only [fullNorm,Polynomial.map_mul,Polynomial.map_sub,Polynomial.map_X,Polynomial.map_C,
    clearedRoots,cleared_norm_integral zeta ell weight positive primitive unit]

theorem every_norm_coefficient_integral {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (exceptional : PowerSeries Int) (i : Nat) (within : i≤ell+1) :
    (PowerSeries.map (Int.castRingHom F)) ((fullNorm ell weight unit exceptional).coeff (ell+1-i)) =
      normCoeff (clearedRoots zeta ell weight unit exceptional) i := by
  rw [← Polynomial.coeff_map,full_norm_integral zeta ell weight positive primitive unit exceptional]
  have card : Fintype.card (Option (Fin ell))=ell+1 := by simp
  simpa only [card] using norm_coefficient_of_product
    (clearedRoots zeta ell weight unit exceptional) i (by simpa only [card] using within)

theorem every_norm_cell_integral {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (exceptional : PowerSeries Int) (i n : Nat) (within : i≤ell+1) :
    PowerSeries.coeff n (normCoeff (clearedRoots zeta ell weight unit exceptional) i) =
      ((PowerSeries.coeff n ((fullNorm ell weight unit exceptional).coeff (ell+1-i)) : Int) : F) := by
  rw [← every_norm_coefficient_integral zeta ell weight positive primitive unit exceptional i within,
    PowerSeries.coeff_map]
  rfl

end Cryptopals.SEAEtaIntegralNorm59
