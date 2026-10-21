import SchoofPsi17Bezout
import SchoofPsi17ClassicalFinal
import SchoofOddTorsionGate

/-! Squarefreeness and exact geometric root count for classical Ψ₁₇ on
    the published curve. -/
namespace Cryptopals.SchoofPsi17Count

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi17ClassicalFinal

abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem published_psi17_squarefree : Squarefree (W.preΨ (17 : ℤ)) := by
  rw [← published_psi17_represents_classical]
  change Squarefree (fromCoefficients (Cryptopals.SchoofIntBridge.castCoefficients
    field Cryptopals.SchoofPsi17ClassicalData.psi17))
  rw [← Cryptopals.SchoofPsi17BezoutData.coefficients_eq_classical]
  exact Cryptopals.SchoofPsi17Bezout.coefficients_squarefree

theorem published_base_psi17_roots_card
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] :
    Fintype.card ((W.preΨ (17 : ℤ)).rootSet K) = 144 := by
  have seventeenNonzero : (17 : ZMod field) ≠ 0 := by decide
  have nonzero : W.preΨ (17 : ℤ) ≠ 0 :=
    W.preΨ_ne_zero (by exact_mod_cast seventeenNonzero)
  have separable : (W.preΨ (17 : ℤ)).Separable :=
    PerfectField.separable_iff_squarefree.mpr published_psi17_squarefree
  have degree : (W.preΨ (17 : ℤ)).natDegree = 144 := by
    simpa [W, show ¬ Even (17 : ℤ) by decide] using
      (WeierstrassCurve.natDegree_preΨ (W := W)
        (n := (17 : ℤ)) (by exact_mod_cast seventeenNonzero))
  exact ((Polynomial.card_rootSet_eq_natDegree_iff_of_splits
    nonzero (IsAlgClosed.splits _)).mpr separable).trans degree

/-- The actual coordinate-power Frobenius permutes the 144 geometric roots. -/
theorem published_psi17_roots_frobenius_bijOn
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field] :
    Set.BijOn (fun x : K => x ^ field)
      {x : K | ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).preΨ (17 : ℤ)).eval x = 0}
      {x : K | ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).preΨ (17 : ℤ)).eval x = 0} := by
  exact Cryptopals.SchoofOddTorsionGate.classical_odd_roots_frobenius_bijOn
    field (-95051) 11279326 17 (by decide) (by decide)
    (by decide) (K := K)

end Cryptopals.SchoofPsi17Count
