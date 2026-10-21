import SchoofPsi11ElevenStep0
import SchoofPsi11ElevenStep1
import SchoofPsi11ElevenStep2
import SchoofPsi11ElevenStep3
import SchoofPsi11ElevenStep4
import SchoofPsi11ElevenStep5
import SchoofPsi11ElevenStep6
import SchoofPsi11ElevenStep7

/-! The generated eleventh division polynomial is the classical one on the
    published curve; its certified Bézout witness therefore applies there. -/
namespace Cryptopals.SchoofPsi11ClassicalFinal

set_option maxHeartbeats 1000000

open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7Published
open Cryptopals.SchoofPsi11Classical
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem psi5_square_represents : denote psi5Square = W.preΨ (5 : ℤ) ^ 2 := by
  have h := congrArg denote Cryptopals.SchoofPsi11ElevenStep0.psi5_square
  rw [denote_mul, psi5_represents] at h
  simpa [pow_two, W] using h.symm

theorem psi5_cube_represents : denote psi5Cube = W.preΨ (5 : ℤ) ^ 3 := by
  have h := congrArg denote Cryptopals.SchoofPsi11ElevenStep1.psi5_cube
  rw [denote_mul, psi5_square_represents, psi5_represents] at h
  simpa [pow_succ, W] using h.symm

theorem psi6_square_represents : denote psi6Square = W.preΨ (6 : ℤ) ^ 2 := by
  have h := congrArg denote Cryptopals.SchoofPsi11ElevenStep2.psi6_square
  rw [denote_mul, published_psi6_represents_classical] at h
  simpa [pow_two, W] using h.symm

theorem psi6_cube_represents : denote psi6Cube = W.preΨ (6 : ℤ) ^ 3 := by
  have h := congrArg denote Cryptopals.SchoofPsi11ElevenStep3.psi6_cube
  rw [denote_mul, psi6_square_represents,
    published_psi6_represents_classical] at h
  simpa [pow_succ, W] using h.symm

theorem eleven_left_represents :
    denote elevenLeft = W.preΨ (7 : ℤ) * W.preΨ (5 : ℤ) ^ 3 := by
  have h := congrArg denote Cryptopals.SchoofPsi11ElevenStep4.eleven_left
  rw [denote_mul, published_psi7_represents_classical,
    psi5_cube_represents] at h
  exact h.symm

theorem eleven_right_inner_represents :
    denote elevenRightInner = W.preΨ₄ * W.preΨ (6 : ℤ) ^ 3 := by
  have h := congrArg denote
    Cryptopals.SchoofPsi11ElevenStep5.eleven_right_inner
  rw [denote_mul, psi4_represents, psi6_cube_represents] at h
  exact h.symm

theorem eleven_right_represents :
    denote elevenRight =
      W.preΨ₄ * W.preΨ (6 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 := by
  have h := congrArg denote Cryptopals.SchoofPsi11ElevenStep6.eleven_right
  rw [denote_mul, eleven_right_inner_represents,
    psi2_square_represents] at h
  exact h.symm

theorem published_psi11_represents_classical :
    denote Cryptopals.SchoofPsi11PublishedData.coefficients =
      W.preΨ (11 : ℤ) := by
  have h := Cryptopals.SchoofIntBridge.sourceIntegerDifference_correct
    field elevenLeft elevenRight
  change denote (Cryptopals.SchoofIntBridge.sourceIntegerDifference
    field elevenLeft elevenRight) =
      denote elevenLeft - denote elevenRight at h
  rw [Cryptopals.SchoofPsi11ElevenStep7.eleven_difference,
    eleven_left_represents, eleven_right_represents] at h
  have classical := shortCurve_prePsi_odd_host
    (-95051 : ZMod field) (11279326 : ZMod field) 5
  have formula : W.preΨ (11 : ℤ) =
      W.preΨ (7 : ℤ) * W.preΨ (5 : ℤ) ^ 3 -
        W.preΨ₄ * W.preΨ (6 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      WeierstrassCurve.preΨ_four,
      show ¬Even (5 : ℤ) by decide,
      ↓reduceIte, _root_.mul_one, _root_.one_mul,
      shortCurve_psi2Squared] using classical
  exact h.trans formula.symm

theorem published_psi11_squarefree : Squarefree (W.preΨ (11 : ℤ)) := by
  rw [← published_psi11_represents_classical]
  exact Cryptopals.SchoofPsi11Published.coefficients_squarefree

theorem published_psi11_squarefree_extension
    {K : Type*} [Field K] [IsAlgClosed K]
    [Algebra (ZMod field) K] :
    Squarefree
      ((shortCurve (((-95051 : ℤ) : K))
        (((11279326 : ℤ) : K))).preΨ (11 : ℤ)) := by
  let hom := algebraMap (ZMod field) K
  let a : K := hom (-95051 : ZMod field)
  let b : K := hom (11279326 : ZMod field)
  have curveMap : W.map hom = shortCurve a b := by
    ext <;> simp [W, shortCurve, a, b]
  have psiMap : (W.preΨ (11 : ℤ)).map hom =
      (shortCurve a b).preΨ (11 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have separable : (W.preΨ (11 : ℤ)).Separable :=
    PerfectField.separable_iff_squarefree.mpr published_psi11_squarefree
  have extensionSeparable : ((shortCurve a b).preΨ (11 : ℤ)).Separable := by
    rw [← psiMap]
    exact (Polynomial.separable_map hom).mpr separable
  have extensionSquarefree : Squarefree
      ((shortCurve a b).preΨ (11 : ℤ)) :=
    PerfectField.separable_iff_squarefree.mp extensionSeparable
  have ha : a = (((-95051 : ℤ) : K)) := by
    exact map_intCast hom (-95051 : ℤ)
  have hb : b = (((11279326 : ℤ) : K)) := by
    exact map_intCast hom (11279326 : ℤ)
  rwa [ha, hb] at extensionSquarefree

/-- All sixty distinct eleventh-division x-roots exist over an algebraic
    closure. Identifying them with eleven-torsion still needs the root law. -/
theorem published_psi11_geometric_roots
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [((shortCurve (((-95051 : ℤ) : K))
      (((11279326 : ℤ) : K))).IsElliptic)] :
    Fintype.card
      (((shortCurve (((-95051 : ℤ) : K))
        (((11279326 : ℤ) : K))).preΨ (11 : ℤ)).rootSet K) = 60 := by
  let Wk := shortCurve (((-95051 : ℤ) : K)) (((11279326 : ℤ) : K))
  have elevenNonzero : (11 : K) ≠ 0 := by
    let hom := algebraMap (ZMod field) K
    have base : (11 : ZMod field) ≠ 0 := by decide
    have mapped : hom (11 : ZMod field) ≠ hom 0 :=
      (RingHom.injective hom).ne base
    simpa only [map_ofNat, map_zero] using mapped
  have nonzero : Wk.preΨ (11 : ℤ) ≠ 0 :=
    Wk.preΨ_ne_zero (by exact_mod_cast elevenNonzero)
  have separable : (Wk.preΨ (11 : ℤ)).Separable :=
    PerfectField.separable_iff_squarefree.mpr
      (published_psi11_squarefree_extension (K := K))
  have degree : (Wk.preΨ (11 : ℤ)).natDegree = 60 := by
    simpa [Wk, show ¬ Even (11 : ℤ) by decide] using
      (WeierstrassCurve.natDegree_preΨ (W := Wk)
        (n := (11 : ℤ)) (by exact_mod_cast elevenNonzero))
  exact ((Polynomial.card_rootSet_eq_natDegree_iff_of_splits
    nonzero (IsAlgClosed.splits _)).mpr separable).trans degree

end Cryptopals.SchoofPsi11ClassicalFinal
