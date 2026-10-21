import SchoofPsi19Bezout
import SchoofPsi19ClassicalFinal
import SchoofOddTorsionGate

/-! Squarefreeness, geometric root count, and Frobenius stability for
the classical nineteenth division polynomial on the published curve. -/
namespace Cryptopals.SchoofPsi19Count

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi19ClassicalFinal

abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem published_psi19_squarefree : Squarefree (W.preΨ (19 : ℤ)) := by
  rw [← published_psi19_represents_classical]
  change Squarefree (fromCoefficients (Cryptopals.SchoofIntBridge.castCoefficients
    field Cryptopals.SchoofPsi19ClassicalData.psi19))
  rw [← Cryptopals.SchoofPsi19BezoutData.coefficients_eq_classical]
  exact Cryptopals.SchoofPsi19Bezout.coefficients_squarefree

theorem published_base_psi19_roots_card
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] :
    Fintype.card ((W.preΨ (19 : ℤ)).rootSet K) = 180 := by
  have nineteenNonzero : (19 : ZMod field) ≠ 0 := by decide
  have nonzero : W.preΨ (19 : ℤ) ≠ 0 :=
    W.preΨ_ne_zero (by exact_mod_cast nineteenNonzero)
  have separable : (W.preΨ (19 : ℤ)).Separable :=
    PerfectField.separable_iff_squarefree.mpr published_psi19_squarefree
  have degree : (W.preΨ (19 : ℤ)).natDegree = 180 := by
    simpa [W, show ¬ Even (19 : ℤ) by decide] using
      (WeierstrassCurve.natDegree_preΨ (W := W)
        (n := (19 : ℤ)) (by exact_mod_cast nineteenNonzero))
  exact ((Polynomial.card_rootSet_eq_natDegree_iff_of_splits
    nonzero (IsAlgClosed.splits _)).mpr separable).trans degree

theorem published_psi19_roots_frobenius_bijOn
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field] :
    Set.BijOn (fun x : K => x ^ field)
      {x : K | ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).preΨ (19 : ℤ)).eval x = 0}
      {x : K | ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).preΨ (19 : ℤ)).eval x = 0} := by
  exact Cryptopals.SchoofOddTorsionGate.classical_odd_roots_frobenius_bijOn
    field (-95051) 11279326 19 (by decide) (by decide)
    (by decide) (K := K)

end Cryptopals.SchoofPsi19Count
