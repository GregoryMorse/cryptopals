import SchoofTorsionCountBridge
import SchoofPsi3Initial
import SchoofPsi3Root
import SchoofProjectiveGroup
import Mathlib.FieldTheory.Separable

/-! The complete classical ψ₃ x-root count in an algebraic closure. -/
namespace Cryptopals.SchoofPsi3TorsionCount

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofPsi3Initial
open Polynomial

/-- On every nonsingular short curve in characteristic above three, the
    classical third division polynomial has four distinct geometric roots. -/
theorem psi3_rootSet_card_four (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (large : 3 < p)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K]
    [Algebra (ZMod p) K] :
    Fintype.card
      (((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ)).rootSet K) =
        4 := by
  let psi := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ)
  have squarefree : Squarefree psi := by
    have raw := integer_psi3_base_squarefree p a b large nonsingular
    rw [integer_psi3_base, hostPsi3_eq_classical] at raw
    change Squarefree
      ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ))
    simpa only [WeierstrassCurve.preΨ_three] using raw
  have separable : psi.Separable :=
    PerfectField.separable_iff_squarefree.mpr squarefree
  have degree : psi.natDegree = 4 := by
    simpa [psi] using
      SchoofOddDegree.odd_classical_degree p a b 3
        (by decide) (three_nonzero p large)
  have count := Polynomial.card_rootSet_eq_natDegree separable
    (IsAlgClosed.splits (psi.map (algebraMap (ZMod p) K)))
  change Fintype.card (psi.rootSet K) = 4
  exact count.trans degree

/-- Every geometric ψ₃ root lifts to two distinct curve points of exact
    order three. This is the actual geometric fiber, not just polynomial
    squarefreeness. -/
theorem psi3_root_two_order_three_points
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    (a b x : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (hostPsi3 a b).eval x = 0) :
    ∃ (y : K)
      (positive : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
      (negative : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x (-y)),
      y ≠ 0 ∧
      addOrderOf (WeierstrassCurve.Affine.Point.some x y positive) = 3 ∧
      addOrderOf (WeierstrassCurve.Affine.Point.some x (-y) negative) = 3 ∧
      WeierstrassCurve.Affine.Point.some x y positive ≠
        WeierstrassCurve.Affine.Point.some x (-y) negative := by
  have cubicNonzero : x ^ 3 + a * x + b ≠ 0 := by
    intro zero
    have cubicZero : (cubic a b).eval x = 0 := by
      simpa [cubic] using zero
    exact (SchoofComponentSplit.psi3_nonzero_at_cubic_root a b x
      nonsingular cubicZero) root
  obtain ⟨y, square⟩ := IsAlgClosed.exists_pow_nat_eq
    (x ^ 3 + a * x + b) (by decide : 0 < 2)
  have yNonzero : y ≠ 0 := by
    intro zero
    apply cubicNonzero
    simpa [zero] using square.symm
  have onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Equation
      x y := by
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff]
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using square
  have onCurveNeg : (Cryptopals.QuadraticTwistCount.shortCurve a b).Equation
      x (-y) := by
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff]
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using square
  have positive :=
    (Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff_nonsingular.mp
      onCurve
  have negative :=
    (Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff_nonsingular.mp
      onCurveNeg
  refine ⟨y, positive, negative, yNonzero, ?_, ?_, ?_⟩
  · exact SchoofProjectiveGroup.hostPsi3_root_exact_order_three a b x y
      positive twoNonzero nonsingular root
  · exact SchoofProjectiveGroup.hostPsi3_root_exact_order_three a b x (-y)
      negative twoNonzero nonsingular root
  · intro equal
    have coordinates := congrArg
      (SchoofProjectiveGroup.groupAffine a b) equal
    have signs : y = -y := by
      simpa [SchoofProjectiveGroup.groupAffine] using coordinates
    have twice : (2 : K) * y = 0 := by linear_combination signs
    exact yNonzero ((mul_eq_zero.mp twice).resolve_left twoNonzero)

/-- A root of the prime-field classical polynomial remains a root of the
    host ψ₃ formula after base change to the algebraic closure. -/
theorem psi3_rootSet_host_root (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) {K : Type*} [Field K] [Algebra (ZMod p) K]
    (x : K)
    (root : x ∈ ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ
      (3 : ℤ)).rootSet K) :
    (hostPsi3 ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).eval x = 0 := by
  let hom := algebraMap (ZMod p) K
  have mappedRoot :
      (((shortCurve (a : ZMod p) (b : ZMod p)).preΨ
        (3 : ℤ)).map hom).eval x = 0 := by
    have h := Polynomial.aeval_eq_zero_of_mem_rootSet root
    simpa only [Polynomial.aeval_def, Polynomial.eval₂_eq_eval_map]
      using h
  have curveMap :
      (shortCurve (a : ZMod p) (b : ZMod p)).map hom =
        shortCurve (hom (a : ZMod p)) (hom (b : ZMod p)) := by
    ext <;> simp [shortCurve]
  rw [← WeierstrassCurve.map_preΨ, curveMap] at mappedRoot
  rw [hostPsi3_eq_classical]
  simpa only [WeierstrassCurve.preΨ_three] using mappedRoot

/-- The host ψ₃ roots in an extension field are exactly the geometric
    roots counted by the prime-field classical `preΨ₃`. -/
theorem psi3_host_root_iff_rootSet (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (large : 3 < p)
    {K : Type*} [Field K] [Algebra (ZMod p) K]
    (x : K) :
    (hostPsi3 ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).eval x = 0 ↔
      x ∈ ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ
        (3 : ℤ)).rootSet K := by
  let psi := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ)
  have degree : psi.natDegree = 4 := by
    simpa [psi] using
      SchoofOddDegree.odd_classical_degree p a b 3
        (by decide) (three_nonzero p large)
  have nonzero : psi ≠ 0 := by
    intro zero
    simp [zero] at degree
  have curveMap :
      (shortCurve (a : ZMod p) (b : ZMod p)).map
        (algebraMap (ZMod p) K) =
        shortCurve ((algebraMap (ZMod p) K) (a : ZMod p))
          ((algebraMap (ZMod p) K) (b : ZMod p)) := by
    ext <;> simp [shortCurve]
  have mapped : psi.map (algebraMap (ZMod p) K) =
      hostPsi3 ((algebraMap (ZMod p) K) (a : ZMod p))
        ((algebraMap (ZMod p) K) (b : ZMod p)) := by
    change ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ
      (3 : ℤ)).map (algebraMap (ZMod p) K) = _
    rw [← WeierstrassCurve.map_preΨ, curveMap,
      WeierstrassCurve.preΨ_three, ← hostPsi3_eq_classical]
  rw [Polynomial.mem_rootSet_of_ne nonzero]
  simp only [Polynomial.aeval_def, Polynomial.eval₂_eq_eval_map,
    mapped]

/-- The four algebraic-closure roots counted above each carry the two
    distinct order-three points proved by the geometric lift. -/
theorem psi3_rootSet_two_order_three_points (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (large : 3 < p)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic]
    (x : K)
    (root : x ∈ ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ
      (3 : ℤ)).rootSet K) :
    ∃ (y : K)
      (positive : (Cryptopals.QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod p) K) (a : ZMod p))
        ((algebraMap (ZMod p) K) (b : ZMod p))).Nonsingular x y)
      (negative : (Cryptopals.QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod p) K) (a : ZMod p))
        ((algebraMap (ZMod p) K) (b : ZMod p))).Nonsingular x (-y)),
      y ≠ 0 ∧
      addOrderOf (WeierstrassCurve.Affine.Point.some x y positive) = 3 ∧
      addOrderOf (WeierstrassCurve.Affine.Point.some x (-y) negative) = 3 ∧
      WeierstrassCurve.Affine.Point.some x y positive ≠
        WeierstrassCurve.Affine.Point.some x (-y) negative := by
  let hom := algebraMap (ZMod p) K
  obtain ⟨twoNonzero, nonsingularK⟩ :=
    Cryptopals.SchoofPsi3Root.extension_psi3_conditions p a b large
      nonsingularBase hom
  exact psi3_root_two_order_three_points
    (hom (a : ZMod p)) (hom (b : ZMod p)) x
    twoNonzero nonsingularK (psi3_rootSet_host_root p a b x root)

/-- The nonzero three-torsion subgroup is finite: its x-image lies in
    the four-element ψ₃ root set, and each x-fiber has at most two points. -/
theorem psi3_nonzero_torsion_finite (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (large : 3 < p)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic] :
    ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).Point |
        point ≠ 0 ∧ 3 • point = 0} : Set _).Finite := by
  classical
  let hom := algebraMap (ZMod p) K
  let curveA := hom (a : ZMod p)
  let curveB := hom (b : ZMod p)
  let psi := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ)
  let torsion : Set (Cryptopals.QuadraticTwistCount.shortCurve
      curveA curveB).Point := {point | point ≠ 0 ∧ 3 • point = 0}
  have rootFinite : (psi.rootSet K).Finite := by
    rw [Polynomial.rootSet_def]
    exact Finset.finite_toSet _
  have imageSubset :
      (Cryptopals.SchoofTorsionFibers.xCoord curveA curveB '' torsion) ⊆
        psi.rootSet K := by
    intro x member
    obtain ⟨point, pointMember, rfl⟩ := member
    obtain ⟨nonzero, order⟩ := pointMember
    cases point with
    | zero => exact False.elim (nonzero rfl)
    | some x y proof =>
        have hostRoot :=
          (SchoofProjectiveGroup.hostPsi3_root_iff_three_torsion_full
            curveA curveB x y proof
            (Cryptopals.SchoofPsi3Root.extension_psi3_conditions p a b
              large nonsingularBase hom).1
            (Cryptopals.SchoofPsi3Root.extension_psi3_conditions p a b
              large nonsingularBase hom).2).2 order
        simpa [Cryptopals.SchoofTorsionFibers.xCoord,
          Cryptopals.SchoofTorsionFibers.pointX,
          SchoofProjectiveGroup.groupAffine, curveA, curveB, psi] using
          (psi3_host_root_iff_rootSet p a b large x).mp hostRoot
  have imageFinite := rootFinite.subset imageSubset
  have finite : torsion.Finite :=
    Cryptopals.SchoofTorsionFibers.finite_of_finite_image_pair_fibers
      torsion (Cryptopals.SchoofTorsionFibers.xCoord curveA curveB)
      Neg.neg imageFinite (by
        intro point pointMember other otherMember same
        exact Cryptopals.SchoofTorsionFibers.xCoord_fiber_eq_or_neg
          curveA curveB other point otherMember.1 pointMember.1 same)
  exact finite

/-- The first prime-to-characteristic torsion cardinality, fully checked:
    there are exactly eight nonzero three-torsion points over the algebraic
    closure (and the identity gives the ninth point). -/
theorem psi3_nonzero_torsion_card_eight (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (large : 3 < p)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic] :
    (psi3_nonzero_torsion_finite p a b large nonsingularBase
      (K := K)).toFinset.card = 8 := by
  classical
  let hom := algebraMap (ZMod p) K
  let curveA := hom (a : ZMod p)
  let curveB := hom (b : ZMod p)
  let psi := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ)
  let torsion : Set (Cryptopals.QuadraticTwistCount.shortCurve
      curveA curveB).Point := {point | point ≠ 0 ∧ 3 • point = 0}
  let finite : torsion.Finite :=
    psi3_nonzero_torsion_finite p a b large nonsingularBase
  let points := finite.toFinset
  have sound : ∀ point ∈ points, point ≠ 0 ∧ 3 • point = 0 := by
    intro point member
    exact finite.mem_toFinset.mp member
  have closed : ∀ point ∈ points, -point ∈ points := by
    intro point member
    obtain ⟨nonzero, order⟩ := sound point member
    apply finite.mem_toFinset.mpr
    constructor
    · intro negZero
      exact nonzero (neg_eq_zero.mp negZero)
    · simpa using congrArg Neg.neg order
  have paired := Cryptopals.SchoofTorsionFibers.finite_odd_torsion_x_count
    curveA curveB points 3 (by decide) sound closed
  have rootFinite : (psi.rootSet K).Finite := by
    rw [Polynomial.rootSet_def]
    exact Finset.finite_toSet _
  have rootCard : rootFinite.toFinset.card = 4 := by
    rw [rootFinite.card_toFinset]
    exact psi3_rootSet_card_four p a b large nonsingularBase
  have imageEq : points.image
      (Cryptopals.SchoofTorsionFibers.xCoord curveA curveB) =
        rootFinite.toFinset := by
    ext x
    constructor
    · intro member
      obtain ⟨point, pointMember, rfl⟩ := Finset.mem_image.mp member
      obtain ⟨nonzero, order⟩ := sound point pointMember
      cases point with
      | zero => exact False.elim (nonzero rfl)
      | some x y proof =>
          have conditions :=
            Cryptopals.SchoofPsi3Root.extension_psi3_conditions p a b
              large nonsingularBase hom
          have hostRoot :=
            (SchoofProjectiveGroup.hostPsi3_root_iff_three_torsion_full
              curveA curveB x y proof conditions.1 conditions.2).2 order
          have root :=
            (psi3_host_root_iff_rootSet p a b large x).mp hostRoot
          apply rootFinite.mem_toFinset.mpr
          simpa [Cryptopals.SchoofTorsionFibers.xCoord,
            Cryptopals.SchoofTorsionFibers.pointX,
            SchoofProjectiveGroup.groupAffine, curveA, curveB, psi]
            using root
    · intro member
      have root : x ∈ psi.rootSet K := rootFinite.mem_toFinset.mp member
      obtain ⟨y, positive, negative, yNonzero, order, _, _⟩ :=
        psi3_rootSet_two_order_three_points p a b large nonsingularBase
          x root
      let point : (Cryptopals.QuadraticTwistCount.shortCurve
          curveA curveB).Point :=
        WeierstrassCurve.Affine.Point.some x y positive
      have pointMember : point ∈ points := by
        apply finite.mem_toFinset.mpr
        constructor
        · simp [point]
        · change 3 • (WeierstrassCurve.Affine.Point.some x y positive) = 0
          rw [← order]
          exact addOrderOf_nsmul_eq_zero _
      apply Finset.mem_image.mpr
      refine ⟨point, pointMember, ?_⟩
      simp [point, Cryptopals.SchoofTorsionFibers.xCoord,
        Cryptopals.SchoofTorsionFibers.pointX,
        SchoofProjectiveGroup.groupAffine]
  rw [imageEq, rootCard] at paired
  simpa [points, finite, torsion] using paired

/-- Including the identity, the third torsion subgroup has exactly nine
    elements. This is the `ell=3` instance of the general `ell²` theorem. -/
theorem psi3_torsion_card_nine (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (large : 3 < p)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic] :
    ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).Point |
        3 • point = 0} : Set _).ncard = 9 := by
  classical
  let curveA := (algebraMap (ZMod p) K) (a : ZMod p)
  let curveB := (algebraMap (ZMod p) K) (b : ZMod p)
  let nonzero : Set (Cryptopals.QuadraticTwistCount.shortCurve
      curveA curveB).Point := {point | point ≠ 0 ∧ 3 • point = 0}
  let finite : nonzero.Finite :=
    psi3_nonzero_torsion_finite p a b large nonsingularBase
  have nonzeroCard : nonzero.ncard = 8 := by
    rw [Set.ncard_eq_toFinset_card nonzero finite]
    exact psi3_nonzero_torsion_card_eight p a b large nonsingularBase
  have zeroNot : (0 : (Cryptopals.QuadraticTwistCount.shortCurve
      curveA curveB).Point) ∉ nonzero := by
    simp [nonzero]
  have full : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      curveA curveB).Point | 3 • point = 0} : Set _) =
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

end Cryptopals.SchoofPsi3TorsionCount
