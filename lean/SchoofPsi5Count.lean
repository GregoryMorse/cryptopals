import SchoofPsi5Published
import SchoofTorsionFibers

/-! Exact geometric five-torsion cardinality for the published curve. -/
namespace Cryptopals.SchoofPsi5Count

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofTorsionFibers
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

theorem published_five_torsion_card_twenty_four
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] :
    ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod field) K) (-95051 : ZMod field))
        ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Point |
      point ≠ 0 ∧ 5 • point = 0} : Set _).ncard = 24 := by
  let hom := algebraMap (ZMod field) K
  let a : K := hom (-95051 : ZMod field)
  let b : K := hom (11279326 : ZMod field)
  let psi := (Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)).preΨ (5 : ℤ)
  have psiNonzero : psi ≠ 0 :=
    (Cryptopals.SchoofTorsionRing.shortCurve
      (-95051 : ZMod field) (11279326 : ZMod field)).preΨ_ne_zero
        (by decide)
  have rootFinite : (psi.rootSet K).Finite := by
    rw [Polynomial.rootSet_def]
    exact Finset.finite_toSet _
  let roots := rootFinite.toFinset
  have rootsCard : roots.card = 12 := by
    rw [rootFinite.card_toFinset]
    exact Cryptopals.SchoofPsi5Initial.published_psi5_rootSet_card_twelve
  have vanishes : ∀ P :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Point,
      P ≠ 0 → 5 • P = 0 → xCoord a b P ∈ roots := by
    intro P nonzero killed
    cases P with
    | zero => exact False.elim (nonzero rfl)
    | some x y h =>
        have mappedRoot :=
          (Cryptopals.SchoofPsi5Published.published_psi5_root_iff_five_torsion
            x y h).mpr killed
        have root : x ∈ psi.rootSet K := by
          rw [Polynomial.mem_rootSet_of_ne psiNonzero]
          simpa only [psi, Polynomial.aeval_def,
            Polynomial.eval₂_eq_eval_map] using mappedRoot
        apply rootFinite.mem_toFinset.mpr
        simpa [xCoord, pointX,
          Cryptopals.SchoofProjectiveGroup.groupAffine] using root
  have lifts : ∀ x ∈ roots,
      ∃ P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point,
        P ≠ 0 ∧ 5 • P = 0 ∧ xCoord a b P = x := by
    intro x member
    have root : x ∈ psi.rootSet K :=
      rootFinite.mem_toFinset.mp member
    obtain ⟨y, h, _, killed⟩ :=
      Cryptopals.SchoofPsi5Published.published_psi5_root_lifts_to_five_torsion
        x root
    let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
      WeierstrassCurve.Affine.Point.some x y h
    refine ⟨P, ?_, ?_, ?_⟩
    · exact WeierstrassCurve.Affine.Point.some_ne_zero h
    · exact killed
    · simp [P, xCoord, pointX,
        Cryptopals.SchoofProjectiveGroup.groupAffine]
  obtain ⟨finite, doubled⟩ :=
    odd_torsion_card_of_exact_x_roots a b 5 (by decide) roots
      vanishes lifts
  rw [Set.ncard_eq_toFinset_card _ finite]
  rw [doubled, rootsCard]

/-- Adding the identity gives all twenty-five geometric five-torsion
    points on the published curve. -/
theorem published_five_torsion_card_twenty_five
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] :
    ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod field) K) (-95051 : ZMod field))
        ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Point |
      5 • point = 0} : Set _).ncard = 25 := by
  let a : K := (algebraMap (ZMod field) K) (-95051 : ZMod field)
  let b : K := (algebraMap (ZMod field) K) (11279326 : ZMod field)
  let nonzero : Set (Cryptopals.QuadraticTwistCount.shortCurve
      a b).Point := {point | point ≠ 0 ∧ 5 • point = 0}
  have nonzeroCard : nonzero.ncard = 24 :=
    published_five_torsion_card_twenty_four
  have finite : nonzero.Finite :=
    Set.finite_of_ncard_ne_zero (by rw [nonzeroCard]; decide)
  have zeroNot : (0 : (Cryptopals.QuadraticTwistCount.shortCurve
      a b).Point) ∉ nonzero := by
    simp [nonzero]
  have full : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      a b).Point | 5 • point = 0} : Set _) =
      insert 0 nonzero := by
    ext point
    constructor
    · intro order
      by_cases isZero : point = 0
      · simp [isZero]
      · exact Set.mem_insert_iff.mpr
          (Or.inr (show point ∈ nonzero from ⟨isZero, order⟩))
    · intro member
      rcases Set.mem_insert_iff.mp member with zero | other
      · subst point
        simp
      · exact other.2
  rw [full, Set.ncard_insert_of_notMem zeroNot finite]
  omega

end Cryptopals.SchoofPsi5Count
