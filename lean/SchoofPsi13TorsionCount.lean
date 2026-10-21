import SchoofPsi13PublishedVanishing
import SchoofPsi13PublishedRootLaw
import SchoofPsi13Count

/-! Exact geometric thirteen-torsion count for the published curve. -/
namespace Cryptopals.SchoofPsi13TorsionCount

open Cryptopals.SchoofTorsionFibers

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem published_thirteen_torsion_card
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point |
      point ≠ 0 ∧ 13 • point = 0} : Set _).ncard = 168 := by
  let psi := W.preΨ (13 : ℤ)
  have rootFinite : (psi.rootSet K).Finite := by
    rw [Polynomial.rootSet_def]
    exact Finset.finite_toSet _
  let roots := rootFinite.toFinset
  have rootCount : roots.card = 84 := by
    rw [rootFinite.card_toFinset]
    exact Cryptopals.SchoofPsi13Count.published_base_psi13_roots_card
  have vanishes : ∀ point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point,
      point ≠ 0 → 13 • point = 0 →
        xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point ∈
          psi.rootSet K := by
    intro point nonzero torsion
    exact Cryptopals.SchoofPsi13PublishedVanishing.published_thirteen_torsion_vanishes
      point nonzero torsion
  have lifts : ∀ x ∈ psi.rootSet K,
      ∃ point : (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point,
        point ≠ 0 ∧ 13 • point = 0 ∧
          xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point = x := by
    intro x root
    exact Cryptopals.SchoofPsi13PublishedRootLaw.published_psi13_roots_lift_to_torsion
      x root
  obtain ⟨finite, doubled⟩ := odd_torsion_card_of_exact_x_roots
    ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) 13 (by decide) roots
      (by
        intro point nonzero torsion
        exact rootFinite.mem_toFinset.mpr (vanishes point nonzero torsion))
      (by
        intro x member
        exact lifts x (rootFinite.mem_toFinset.mp member))
  rw [Set.ncard_eq_toFinset_card _ finite]
  rw [doubled, rootCount]

end Cryptopals.SchoofPsi13TorsionCount
