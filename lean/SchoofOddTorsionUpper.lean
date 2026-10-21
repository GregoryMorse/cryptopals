import SchoofOddTorsionGate

/-! The degree-only half of the odd-division-polynomial torsion count.
    Root-to-torsion surjectivity and squarefreeness are unnecessary for
    this upper bound; only vanishing on the actual torsion is assumed. -/

namespace Cryptopals.SchoofOddTorsionUpper

open Cryptopals.SchoofTorsionFibers
open Cryptopals.QuadraticTwistCount
open Polynomial

theorem odd_torsion_card_le_twice_polynomial_degree
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (n : ℕ) (odd : Odd n) (psi : Polynomial K)
    (nonzero : psi ≠ 0)
    (vanishes : ∀ point : (shortCurve a b).Point,
      point ≠ 0 → n • point = 0 →
        psi.eval (xCoord a b point) = 0) :
    ({point : (shortCurve a b).Point |
      point ≠ 0 ∧ n • point = 0} : Set _).ncard ≤
        2 * psi.natDegree := by
  classical
  let torsion : Set (shortCurve a b).Point :=
    {point | point ≠ 0 ∧ n • point = 0}
  have rootFinite : (psi.rootSet K).Finite := psi.rootSet_finite K
  have imageFinite : (xCoord a b '' torsion).Finite := by
    apply rootFinite.subset
    intro x member
    obtain ⟨point, pointMember, rfl⟩ := member
    have root := vanishes point pointMember.1 pointMember.2
    exact (Polynomial.mem_rootSet_of_ne nonzero).mpr
      (by simpa [Polynomial.aeval_def] using root)
  have finite : torsion.Finite :=
    finite_of_finite_image_pair_fibers torsion (xCoord a b)
      Neg.neg imageFinite (by
        intro point pointMember other otherMember same
        exact xCoord_fiber_eq_or_neg a b other point
          otherMember.1 pointMember.1 same)
  let points := finite.toFinset
  have sound : ∀ point ∈ points, point ≠ 0 ∧ n • point = 0 := by
    intro point member
    exact finite.mem_toFinset.mp member
  have closed : ∀ point ∈ points, -point ∈ points := by
    intro point member
    obtain ⟨nonzero, killed⟩ := sound point member
    apply finite.mem_toFinset.mpr
    refine ⟨?_, ?_⟩
    · simpa using nonzero
    · simpa using congrArg Neg.neg killed
  have doubled := finite_odd_torsion_x_count a b points n odd sound closed
  have imageBound : (points.image (xCoord a b)).card ≤
      rootFinite.toFinset.card := by
    apply Finset.card_le_card
    intro x member
    obtain ⟨point, pointMember, rfl⟩ := Finset.mem_image.mp member
    have root := vanishes point (sound point pointMember).1
      (sound point pointMember).2
    exact rootFinite.mem_toFinset.mpr
      ((Polynomial.mem_rootSet_of_ne nonzero).mpr
        (by simpa [Polynomial.aeval_def] using root))
  have rootBound : rootFinite.toFinset.card ≤ psi.natDegree := by
    simpa only [Set.ncard_eq_toFinset_card _ rootFinite] using
      psi.ncard_rootSet_le K
  rw [Set.ncard_eq_toFinset_card _ finite]
  calc
    points.card = 2 * (points.image (xCoord a b)).card := doubled
    _ ≤ 2 * rootFinite.toFinset.card :=
      Nat.mul_le_mul_left _ imageBound
    _ ≤ 2 * psi.natDegree := Nat.mul_le_mul_left _ rootBound

/-- A nonzero classical odd division polynomial has degree
    `(ell²-1)/2`. Its vanishing on nonzero `ell`-torsion therefore
    bounds that torsion by `ell²-1` points without squarefreeness,
    algebraic closure, or a root-to-point lifting theorem. -/
theorem classical_odd_torsion_card_le
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (ell : ℕ) (odd : Odd ell) (primeToField : (ell : K) ≠ 0)
    (vanishes : ∀ point : (shortCurve a b).Point,
      point ≠ 0 → ell • point = 0 →
        ((shortCurve a b).preΨ (ell : ℤ)).eval
          (xCoord a b point) = 0) :
    ({point : (shortCurve a b).Point |
      point ≠ 0 ∧ ell • point = 0} : Set _).ncard ≤
        ell ^ 2 - 1 := by
  have nonzero : (shortCurve a b).preΨ (ell : ℤ) ≠ 0 :=
    (shortCurve a b).preΨ_ne_zero (by exact_mod_cast primeToField)
  have degree : ((shortCurve a b).preΨ (ell : ℤ)).natDegree =
      (ell ^ 2 - 1) / 2 := by
    have notEven : ¬ Even (ell : ℤ) := by
      obtain ⟨k, hk⟩ := odd
      intro even
      obtain ⟨j, hj⟩ := even
      omega
    simpa [Int.natAbs_natCast, notEven] using
      (WeierstrassCurve.natDegree_preΨ
        (W := shortCurve a b) (n := (ell : ℤ))
        (by exact_mod_cast primeToField))
  have bound := odd_torsion_card_le_twice_polynomial_degree
    a b ell odd ((shortCurve a b).preΨ (ell : ℤ)) nonzero vanishes
  obtain ⟨k, hk⟩ := odd
  have square : ell ^ 2 = 2 * (2 * k ^ 2 + 2 * k) + 1 := by
    rw [hk]
    ring
  have squareEven : ell ^ 2 - 1 = 2 * (2 * k ^ 2 + 2 * k) := by
    omega
  rw [degree] at bound
  rw [squareEven] at bound ⊢
  omega

/-- Adding the identity to a finite nonzero torsion family transports
    the degree bound to Mathlib's canonical torsion subgroup. -/
theorem torsion_subgroup_card_le_of_nonzero_bound
    {G : Type*} [AddCommGroup G] (ell : ℕ)
    (ellPositive : 0 < ell)
    (finite : ({point : G | point ≠ 0 ∧ ell • point = 0} : Set G).Finite)
    (bound : ({point : G | point ≠ 0 ∧ ell • point = 0} : Set G).ncard ≤
      ell ^ 2 - 1) :
    Nat.card (AddSubgroup.torsionBy G ell) ≤ ell ^ 2 := by
  let nonzero : Set G := {point | point ≠ 0 ∧ ell • point = 0}
  let full : Set G := {point | ell • point = 0}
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
  have absent : (0 : G) ∉ nonzero := by simp [nonzero]
  have fullBound : full.ncard ≤ ell ^ 2 := by
    rw [fullEq, Set.ncard_insert_of_notMem absent finite]
    have positive : 0 < ell ^ 2 := pow_pos ellPositive _
    change nonzero.ncard ≤ ell ^ 2 - 1 at bound
    omega
  have equivalent : (AddSubgroup.torsionBy G ell) ≃ full :=
    Equiv.subtypeEquiv (Equiv.refl G) (by
      intro point
      simp [full])
  exact (Nat.card_congr equivalent).le.trans fullBound

theorem classical_odd_torsion_subgroup_card_le
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (ell : ℕ) (odd : Odd ell) (primeToField : (ell : K) ≠ 0)
    (vanishes : ∀ point : (shortCurve a b).Point,
      point ≠ 0 → ell • point = 0 →
        ((shortCurve a b).preΨ (ell : ℤ)).eval
          (xCoord a b point) = 0) :
    Nat.card (AddSubgroup.torsionBy (shortCurve a b).Point ell) ≤
      ell ^ 2 := by
  have nonzero : (shortCurve a b).preΨ (ell : ℤ) ≠ 0 :=
    (shortCurve a b).preΨ_ne_zero (by exact_mod_cast primeToField)
  have finite := torsion_finite_of_polynomial_vanishing
    a b ell ((shortCurve a b).preΨ (ell : ℤ)) nonzero vanishes
  have ellPositive : 0 < ell := by
    obtain ⟨k, hk⟩ := odd
    omega
  exact torsion_subgroup_card_le_of_nonzero_bound ell ellPositive finite
    (classical_odd_torsion_card_le a b ell odd primeToField vanishes)

end Cryptopals.SchoofOddTorsionUpper
