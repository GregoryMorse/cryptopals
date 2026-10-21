import SchoofPsi19PublishedVanishing
import SchoofPsi19PublishedRootLift
import SchoofPsi19Count

/-! Exact geometric nineteen-torsion count for the published curve. -/
namespace Cryptopals.SchoofPsi19TorsionCount

open Cryptopals.SchoofTorsionFibers

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem published_nineteen_torsion_card
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point |
      point ≠ 0 ∧ 19 • point = 0} : Set _).ncard = 360 := by
  let psi := W.preΨ (19 : ℤ)
  have rootFinite : (psi.rootSet K).Finite := by
    rw [Polynomial.rootSet_def]
    exact Finset.finite_toSet _
  let roots := rootFinite.toFinset
  have rootCount : roots.card = 180 := by
    rw [rootFinite.card_toFinset]
    exact Cryptopals.SchoofPsi19Count.published_base_psi19_roots_card
  have vanishes : ∀ point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point,
      point ≠ 0 → 19 • point = 0 →
        xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point ∈
          psi.rootSet K := by
    intro point nonzero torsion
    exact Cryptopals.SchoofPsi19PublishedVanishing.published_nineteen_torsion_vanishes
      point nonzero torsion
  have lifts : ∀ x ∈ psi.rootSet K,
      ∃ point : (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point,
        point ≠ 0 ∧ 19 • point = 0 ∧
          xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point = x := by
    intro x root
    exact Cryptopals.SchoofPsi19PublishedRootLift.published_psi19_roots_lift_to_torsion
      x root
  obtain ⟨finite, doubled⟩ := odd_torsion_card_of_exact_x_roots
    ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) 19 (by decide) roots
      (by
        intro point nonzero torsion
        exact rootFinite.mem_toFinset.mpr (vanishes point nonzero torsion))
      (by
        intro x member
        exact lifts x (rootFinite.mem_toFinset.mp member))
  rw [Set.ncard_eq_toFinset_card _ finite]
  rw [doubled, rootCount]

theorem published_nineteen_full_torsion_card
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point |
      19 • point = 0} : Set _).ncard = 361 := by
  let G := (Cryptopals.QuadraticTwistCount.shortCurve
    ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point
  let nonzero : Set G := {point | point ≠ 0 ∧ 19 • point = 0}
  let full : Set G := {point | 19 • point = 0}
  have count : nonzero.ncard = 360 := published_nineteen_torsion_card
  have finite : nonzero.Finite :=
    Set.finite_of_ncard_ne_zero (by rw [count]; decide)
  have absent : (0 : G) ∉ nonzero := by simp [nonzero]
  have fullEq : full = insert 0 nonzero := by
    ext point
    simp only [full, nonzero, Set.mem_ofPred_eq, Set.mem_insert_iff]
    constructor
    · intro killed
      by_cases zero : point = 0
      · exact Or.inl zero
      · exact Or.inr ⟨zero, killed⟩
    · rintro (rfl | ⟨_, killed⟩)
      · simp
      · exact killed
  change full.ncard = 361
  rw [fullEq, Set.ncard_insert_of_notMem absent finite, count]

end Cryptopals.SchoofPsi19TorsionCount
