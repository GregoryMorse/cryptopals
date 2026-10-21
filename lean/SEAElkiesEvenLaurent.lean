import SEAElkiesLaurentTranscendence
import Mathlib.RingTheory.Algebraic.Basic

set_option autoImplicit false

/-! Embed the host's Laurent parameter `t` into the geometric Laurent
parameter `z` by `t ↦ z²`. Injectivity preserves transcendence. -/
namespace Cryptopals.SEAElkiesEvenLaurent

def doubleExponent : ℤ →+ ℤ where
  toFun n := 2 * n
  map_zero' := by norm_num
  map_add' x y := by ring

theorem doubleExponent_injective : Function.Injective doubleExponent := by
  intro x y h
  change 2 * x = 2 * y at h
  omega

theorem doubleExponent_order (x y : ℤ) :
    doubleExponent x ≤ doubleExponent y ↔ x ≤ y := by
  change 2 * x ≤ 2 * y ↔ x ≤ y
  omega

def doubleOrder : ℤ ↪o ℤ where
  toFun := doubleExponent
  inj' := doubleExponent_injective
  map_rel_iff' := by
    intro x y
    exact doubleExponent_order x y

noncomputable def evenLaurent
    (F : Type*) [Field F] : LaurentSeries F →ₐ[F] LaurentSeries F :=
  { (HahnSeries.embDomainRingHom doubleExponent doubleExponent_injective
      doubleExponent_order : LaurentSeries F →+* LaurentSeries F) with
    commutes' := by
      intro c
      simp only [LaurentSeries.algebraMap_apply]
      exact HahnSeries.embDomainRingHom_C }

theorem evenLaurent_injective
    {F : Type*} [Field F] : Function.Injective (evenLaurent F) := by
  exact HahnSeries.embDomain_injective

theorem evenLaurent_transcendental
    {F : Type*} [Field F] (x : LaurentSeries F)
    (hx : Transcendental F x) :
    Transcendental F (evenLaurent F x) := by
  apply transcendental_iff.mpr
  intro P hP
  apply (transcendental_iff.mp hx) P
  apply evenLaurent_injective
  rw [← Polynomial.aeval_algHom_apply, hP, map_zero]

theorem evenLaurent_single
    {F : Type*} [Field F] (e : ℤ) (c : F) :
    evenLaurent F (HahnSeries.single e c) =
      HahnSeries.single (2 * e) c := by
  exact HahnSeries.embDomain_single

theorem evenLaurent_coeff_double
    {F : Type*} [Field F] (U : LaurentSeries F) (k : ℤ) :
    (evenLaurent F U).coeff (2 * k) = U.coeff k := by
  change (HahnSeries.embDomain
    doubleOrder U).coeff (doubleExponent k) = _
  exact HahnSeries.embDomain_coeff

theorem evenLaurent_coeff_odd
    {F : Type*} [Field F] (U : LaurentSeries F) (n : ℤ)
    (odd : n % 2 = 1) :
    (evenLaurent F U).coeff n = 0 := by
  change (HahnSeries.embDomain
    doubleOrder U).coeff n = 0
  apply HahnSeries.embDomain_of_notMem_range
  intro ⟨k, hk⟩
  change 2 * k = n at hk
  omega

end Cryptopals.SEAElkiesEvenLaurent
