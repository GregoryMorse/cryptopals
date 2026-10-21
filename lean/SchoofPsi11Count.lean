import SchoofPsi11PublishedVanishing
import SchoofTorsionFibers

/-! Exact geometric eleven-torsion count for the published curve. -/
namespace Cryptopals.SchoofPsi11Count

open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofTorsionFibers

theorem published_base_psi11_roots_card
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] :
    Fintype.card (((Cryptopals.SchoofTorsionRing.shortCurve
      (-95051 : ZMod field) (11279326 : ZMod field)).preΨ
        (11 : ℤ)).rootSet K) = 60 := by
  let psi := (Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)).preΨ (11 : ℤ)
  have elevenNonzero : (11 : ZMod field) ≠ 0 := by decide
  have nonzero : psi ≠ 0 :=
    (Cryptopals.SchoofTorsionRing.shortCurve
      (-95051 : ZMod field) (11279326 : ZMod field)).preΨ_ne_zero
        (by exact_mod_cast elevenNonzero)
  have separable : psi.Separable :=
    PerfectField.separable_iff_squarefree.mpr
      Cryptopals.SchoofPsi11ClassicalFinal.published_psi11_squarefree
  have degree : psi.natDegree = 60 := by
    simpa [psi, show ¬ Even (11 : ℤ) by decide] using
      (WeierstrassCurve.natDegree_preΨ
        (W := Cryptopals.SchoofTorsionRing.shortCurve
          (-95051 : ZMod field) (11279326 : ZMod field))
        (n := (11 : ℤ)) (by exact_mod_cast elevenNonzero))
  exact ((Polynomial.card_rootSet_eq_natDegree_iff_of_splits
    nonzero (IsAlgClosed.splits _)).mpr separable).trans degree

theorem published_eleven_torsion_card
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point |
      point ≠ 0 ∧ 11 • point = 0} : Set _).ncard = 120 := by
  let psi := (Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)).preΨ (11 : ℤ)
  have rootFinite : (psi.rootSet K).Finite := by
    rw [Polynomial.rootSet_def]
    exact Finset.finite_toSet _
  let roots := rootFinite.toFinset
  have rootCount : roots.card = 60 := by
    rw [rootFinite.card_toFinset]
    have elevenNonzero : (11 : ZMod field) ≠ 0 := by decide
    have nonzero : psi ≠ 0 :=
      (Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).preΨ_ne_zero
          (by exact_mod_cast elevenNonzero)
    have separable : psi.Separable :=
      PerfectField.separable_iff_squarefree.mpr
        Cryptopals.SchoofPsi11ClassicalFinal.published_psi11_squarefree
    have degree : psi.natDegree = 60 := by
      simpa [psi, show ¬ Even (11 : ℤ) by decide] using
        (WeierstrassCurve.natDegree_preΨ
          (W := Cryptopals.SchoofTorsionRing.shortCurve
            (-95051 : ZMod field) (11279326 : ZMod field))
          (n := (11 : ℤ)) (by exact_mod_cast elevenNonzero))
    exact ((Polynomial.card_rootSet_eq_natDegree_iff_of_splits
      nonzero (IsAlgClosed.splits _)).mpr separable).trans degree
  have vanishes : ∀ point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point,
      point ≠ 0 → 11 • point = 0 →
        xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point ∈
          psi.rootSet K := by
    intro point nonzero torsion
    exact Cryptopals.SchoofPsi11PublishedVanishing.published_eleven_torsion_vanishes
      point nonzero torsion
  have lifts : ∀ x ∈ psi.rootSet K,
      ∃ point : (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point,
        point ≠ 0 ∧ 11 • point = 0 ∧
          xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point = x := by
    intro x root
    exact Cryptopals.SchoofPsi11PublishedRootLaw.published_psi11_roots_lift_to_torsion
      x root
  obtain ⟨finite, doubled⟩ := odd_torsion_card_of_exact_x_roots
    ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) 11 (by decide) roots
      (by
        intro point nonzero torsion
        exact rootFinite.mem_toFinset.mpr (vanishes point nonzero torsion))
      (by
        intro x member
        exact lifts x (rootFinite.mem_toFinset.mp member))
  rw [Set.ncard_eq_toFinset_card _ finite]
  rw [doubled, rootCount]

end Cryptopals.SchoofPsi11Count
