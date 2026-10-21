import SchoofPsi17EightXMeaning
import SchoofPsi13RawScalarTwo
import SchoofPsi13SourcePointBridge
import SchoofPsi5Initial

/-! The literal source doubling of P has classical Φ₂ and ΨSq₂
projective coordinates. No torsion-root premise is required. -/
namespace Cryptopals.SchoofPsi19TenAltSecond

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint denotePair)
open Cryptopals.SchoofPsi13ScalarData (two)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem second_x_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denotePoint hom x y two).x =
      (W.Φ (2 : ℤ)).eval₂ hom x := by
  let a := hom (-95051 : ZMod field)
  have source :=
    Cryptopals.SchoofPsi13RawMeaning.source_double_at_curve
      hom x y curve curveA origin
  rw [Cryptopals.SchoofPsi13RawScalarTwo.checked] at source
  have original :=
    Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root hom x y
  change denotePoint hom x y origin =
    (⟨x, y, 1⟩ : Cryptopals.SchoofProjective.Point K) at original
  rw [original] at source
  have slopeA : denotePair hom x y curveA = a := by
    exact Cryptopals.SchoofPsi13JacobianMeaning.scalar_at_root
      hom x y (-95051)
  rw [slopeA] at source
  have psi2 : W.Ψ₂Sq.eval₂ hom x = 4 * y ^ 2 := by
    rw [← Cryptopals.SchoofPsi7PublishedBase.psi2_represents]
    exact Cryptopals.SchoofPsi17EightXMeaning.psi2_at_curve
      hom x y curve
  have psi3 := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    (Cryptopals.SchoofPsi5Initial.classical_psi3_tangent_relation
      (-95051 : ZMod field) (11279326 : ZMod field))
  simp only [eval₂_sub, eval₂_mul, eval₂_pow, eval₂_add,
    eval₂_ofNat, eval₂_X, eval₂_C] at psi3
  have phi2 : (W.Φ (2 : ℤ)).eval₂ hom x =
      (3 * x ^ 2 + a) ^ 2 - 8 * x * y ^ 2 := by
    simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
      show Even (2 : ℤ) by decide, ↓reduceIte,
      Int.reduceAdd, Int.reduceSub,
      WeierstrassCurve.preΨ_one,
      WeierstrassCurve.preΨ_two,
      WeierstrassCurve.preΨ_three,
      _root_.one_mul, _root_.mul_one, one_pow,
      eval₂_sub, eval₂_mul, eval₂_X]
    rw [psi2] at psi3 ⊢
    linear_combination -psi3
  rw [source]
  simp only [Cryptopals.SchoofProjective.double,
    _root_.mul_one]
  calc
    (3 * (x * x) + a) * (3 * (x * x) + a) -
        2 * (4 * x * (y * y)) =
      (3 * x ^ 2 + a) ^ 2 - 8 * x * y ^ 2 := by ring
    _ = (W.Φ (2 : ℤ)).eval₂ hom x := phi2.symm

theorem second_z_squared_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denotePoint hom x y two).z ^ 2 =
      (W.ΨSq (2 : ℤ)).eval₂ hom x := by
  rw [Cryptopals.SchoofPsi13RawScalarDenominators.two_z_at_curve]
  simp only [WeierstrassCurve.ΨSq_two]
  rw [← Cryptopals.SchoofPsi7PublishedBase.psi2_represents,
    Cryptopals.SchoofPsi17EightXMeaning.psi2_at_curve hom x y curve]
  ring

end Cryptopals.SchoofPsi19TenAltSecond
