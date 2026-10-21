import SchoofPsi7PublishedBase
import SchoofPsi7Count
import SchoofPsi5Published

/-! The published curve's classical seventh division polynomial and its
    kernel-checked source-array certificate. -/

namespace Cryptopals.SchoofPsi7Published

open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi5Initial
open Cryptopals.SchoofPsi7Initial

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 7) (AddSubgroup.torsionBy G 7) :=
  AddSubgroup.torsionBy.zmodModule

theorem psi3_square_represents :
    denote psi3Square = W.Ψ₃ ^ 2 := by
  have h := congrArg denote psi3_square
  rw [denote_mul, psi3_represents] at h
  simpa [pow_two, W] using h.symm

theorem psi3_cube_represents :
    denote psi3Cube = W.Ψ₃ ^ 3 := by
  have h := congrArg denote psi3_cube
  rw [denote_mul, psi3_square_represents,
    psi3_represents] at h
  simpa [pow_succ, W] using h.symm

theorem psi2_square_represents :
    denote psi2Square = W.Ψ₂Sq ^ 2 := by
  have h := congrArg denote psi2_square
  rw [denote_mul, psi2_represents] at h
  simpa [pow_two, W] using h.symm

theorem psi4_square_represents :
    denote psi4Square = W.preΨ₄ ^ 2 := by
  have h := congrArg denote psi4_square
  rw [denote_mul, psi4_represents] at h
  simpa [pow_two, W] using h.symm

theorem psi4_cube_represents :
    denote psi4Cube = W.preΨ₄ ^ 3 := by
  have h := congrArg denote psi4_cube
  rw [denote_mul, psi4_square_represents,
    psi4_represents] at h
  simpa [pow_succ, W] using h.symm

theorem five_left_represents :
    denote fiveLeft = W.preΨ₄ * W.Ψ₂Sq ^ 2 := by
  have h := congrArg denote five_left
  rw [denote_mul, psi4_represents,
    psi2_square_represents] at h
  simpa [W] using h.symm

theorem five_right_represents :
    denote fiveRight = -(W.Ψ₃ ^ 3) := by
  have h := congrArg denote five_right
  rw [denote_neg, psi3_cube_represents] at h
  exact h.symm

theorem psi5_represents :
    denote psi5 = W.preΨ (5 : ℤ) := by
  have h := congrArg denote five_recurrence
  rw [denote_add, five_left_represents,
    five_right_represents] at h
  rw [classical_psi5_identity]
  simpa [sub_eq_add_neg, W] using h.symm

theorem seven_left_represents :
    denote sevenLeft = W.preΨ (5 : ℤ) * W.Ψ₃ ^ 3 := by
  have h := congrArg denote seven_left
  rw [denote_mul, psi5_represents,
    psi3_cube_represents] at h
  exact h.symm

theorem seven_right_represents :
    denote sevenRight = -(W.preΨ₄ ^ 3 * W.Ψ₂Sq ^ 2) := by
  have h := congrArg denote seven_right
  rw [denote_neg, denote_mul,
    psi4_cube_represents, psi2_square_represents] at h
  exact h.symm

theorem published_psi7_represents_classical :
    denote coefficients = W.preΨ (7 : ℤ) := by
  have h := congrArg denote seven_recurrence
  rw [denote_add, seven_left_represents,
    seven_right_represents] at h
  rw [classical_psi7_identity]
  simpa [sub_eq_add_neg, W] using h.symm

/-- The generated Bézout witness applies to the actual classical Ψ₇,
    proving squarefreeness for the published Cryptopals curve. -/
theorem published_psi7_squarefree : Squarefree
    (W.preΨ (7 : ℤ)) := by
  have mapped := congrArg denote
    Cryptopals.SchoofPsi7PublishedData.source_bezout
  rw [denote_add, denote_mul, denote_mul] at mapped
  have derivativeMeaning :
      denote (Cryptopals.SchoofIntegerCertificate.integerDerivative
        field coefficients) = (denote coefficients).derivative := by
    exact Cryptopals.SchoofIntegerCertificate.integerDerivative_correct
      field coefficients
  rw [derivativeMeaning] at mapped
  have oneList : denote [1] = 1 := by
    simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
      fromCoefficients_cons, fromCoefficients_empty]
  rw [oneList, published_psi7_represents_classical] at mapped
  have bezout :
      denote bezoutLeft * W.preΨ (7 : ℤ) +
        denote bezoutRight * (W.preΨ (7 : ℤ)).derivative = 1 := by
    exact mapped
  have coprime : IsCoprime
      (W.preΨ (7 : ℤ)) (W.preΨ (7 : ℤ)).derivative :=
    ⟨denote bezoutLeft, denote bezoutRight, bezout⟩
  have separable : (W.preΨ (7 : ℤ)).Separable :=
    (Polynomial.separable_def _).mpr coprime
  exact PerfectField.separable_iff_squarefree.mp separable

set_option maxHeartbeats 1000000 in
theorem published_psi7_squarefree_extension
    {K : Type*} [Field K] [IsAlgClosed K]
    [Algebra (ZMod field) K] :
    Squarefree
      ((shortCurve (((-95051 : ℤ) : K))
        (((11279326 : ℤ) : K))).preΨ (7 : ℤ)) := by
  let hom := algebraMap (ZMod field) K
  let a : K := hom (-95051 : ZMod field)
  let b : K := hom (11279326 : ZMod field)
  have curveMap : W.map hom = shortCurve a b := by
    ext <;> simp [W, shortCurve, a, b]
  have psiMap : (W.preΨ (7 : ℤ)).map hom =
      (shortCurve a b).preΨ (7 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have separable : (W.preΨ (7 : ℤ)).Separable :=
    PerfectField.separable_iff_squarefree.mpr published_psi7_squarefree
  have extensionSeparable : ((shortCurve a b).preΨ (7 : ℤ)).Separable := by
    rw [← psiMap]
    exact (Polynomial.separable_map hom).mpr separable
  have extensionSquarefree : Squarefree
      ((shortCurve a b).preΨ (7 : ℤ)) :=
    PerfectField.separable_iff_squarefree.mp extensionSeparable
  have ha : a = (((-95051 : ℤ) : K)) := by
    exact map_intCast hom (-95051 : ℤ)
  have hb : b = (((11279326 : ℤ) : K)) := by
    exact map_intCast hom (11279326 : ℤ)
  rwa [ha, hb] at extensionSquarefree

private theorem published_seven_nonzero
    {K : Type*} [Field K] [Algebra (ZMod field) K] :
    (7 : K) ≠ 0 := by
  let hom := algebraMap (ZMod field) K
  have base : (7 : ZMod field) ≠ 0 := by decide
  have mapped : hom (7 : ZMod field) ≠ hom 0 :=
    (RingHom.injective hom).ne base
  simpa only [map_ofNat, map_zero] using mapped

/-- The published curve has all 49 geometric seven-torsion points. -/
theorem published_seven_torsion_card_fortynine
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] :
    Nat.card (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (((-95051 : ℤ) : K)) (((11279326 : ℤ) : K))).Point 7) = 49 := by
  let a : K := (-95051 : ℤ)
  let b : K := (11279326 : ℤ)
  have elliptic :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic := by
    simpa [a, b, map_neg, map_ofNat] using
      (Cryptopals.SchoofPsi5Published.published_curve_elliptic
        (K := K))
  letI := elliptic
  exact Cryptopals.SchoofPsi7Count.seven_torsion_subgroup_card_fortynine_of_squarefree
    a b Cryptopals.SchoofPsi5Published.published_two_nonzero
      published_seven_nonzero (by
        simpa [a, b] using published_psi7_squarefree_extension (K := K))

/-- The concrete seven-torsion group has genuine rank-two coordinates. -/
theorem published_seven_torsion_rank_two
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] :
    Nonempty ((AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (((-95051 : ℤ) : K)) (((11279326 : ℤ) : K))).Point 7) ≃ₗ[ZMod 7]
          (Fin 2 → ZMod 7)) := by
  let a : K := (-95051 : ℤ)
  let b : K := (11279326 : ℤ)
  have elliptic :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic := by
    simpa [a, b, map_neg, map_ofNat] using
      (Cryptopals.SchoofPsi5Published.published_curve_elliptic
        (K := K))
  letI := elliptic
  exact Cryptopals.SchoofPsi7Count.seven_torsion_rank_two_of_squarefree
    a b Cryptopals.SchoofPsi5Published.published_two_nonzero
      published_seven_nonzero (by
        simpa [a, b] using published_psi7_squarefree_extension (K := K))

end Cryptopals.SchoofPsi7Published
