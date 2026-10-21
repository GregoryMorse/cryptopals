import SchoofPsi13Bezout
import SchoofPsi13ClassicalFinal

/-! Squarefreeness and exact geometric root count for classical Ψ₁₃ on
    the published curve. -/
namespace Cryptopals.SchoofPsi13Count

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi13ClassicalFinal

abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem published_psi13_squarefree : Squarefree (W.preΨ (13 : ℤ)) := by
  rw [← published_psi13_represents_classical]
  change Squarefree (fromCoefficients (Cryptopals.SchoofIntBridge.castCoefficients
    field Cryptopals.SchoofPsi13PublishedData.coefficients))
  rw [← Cryptopals.SchoofPsi13BezoutData.coefficients_eq_published]
  exact Cryptopals.SchoofPsi13Bezout.coefficients_squarefree

theorem published_base_psi13_roots_card
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] :
    Fintype.card ((W.preΨ (13 : ℤ)).rootSet K) = 84 := by
  have thirteenNonzero : (13 : ZMod field) ≠ 0 := by decide
  have nonzero : W.preΨ (13 : ℤ) ≠ 0 :=
    W.preΨ_ne_zero (by exact_mod_cast thirteenNonzero)
  have separable : (W.preΨ (13 : ℤ)).Separable :=
    PerfectField.separable_iff_squarefree.mpr published_psi13_squarefree
  have degree : (W.preΨ (13 : ℤ)).natDegree = 84 := by
    simpa [W, show ¬ Even (13 : ℤ) by decide] using
      (WeierstrassCurve.natDegree_preΨ (W := W)
        (n := (13 : ℤ)) (by exact_mod_cast thirteenNonzero))
  exact ((Polynomial.card_rootSet_eq_natDegree_iff_of_splits
    nonzero (IsAlgClosed.splits _)).mpr separable).trans degree

end Cryptopals.SchoofPsi13Count
