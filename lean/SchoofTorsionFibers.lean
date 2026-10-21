import SchoofProjectiveGroup

/-! Fibers of the x-coordinate on a short Weierstrass curve. These are
    the geometric two-to-one fibers needed to count odd torsion roots. -/
namespace Cryptopals.SchoofTorsionFibers

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup

variable {K : Type*} [Field K]

/-- At a fixed x-coordinate, the short-curve equation permits only the
    two ordinates y and -y. -/
theorem same_x_y_or_neg (a b x y₁ y₂ : K)
    (first : (shortCurve a b).Nonsingular x y₁)
    (second : (shortCurve a b).Nonsingular x y₂) :
    y₁ = y₂ ∨ y₁ = -y₂ := by
  have equation₁ : y₁ ^ 2 = x ^ 3 + a * x + b := by
    have h := first.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have equation₂ : y₂ ^ 2 = x ^ 3 + a * x + b := by
    have h := second.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have product : (y₁ - y₂) * (y₁ + y₂) = 0 := by
    calc
      (y₁ - y₂) * (y₁ + y₂) = y₁ ^ 2 - y₂ ^ 2 := by ring
      _ = 0 := by rw [equation₁, equation₂]; ring
  rcases mul_eq_zero.mp product with equal | opposite
  · exact Or.inl (sub_eq_zero.mp equal)
  · exact Or.inr (by linear_combination opposite)

/-- Two finite curve points sharing x are equal or negatives. -/
theorem same_x_points_eq_or_neg [DecidableEq K] (a b x y₁ y₂ : K)
    (first : (shortCurve a b).Nonsingular x y₁)
    (second : (shortCurve a b).Nonsingular x y₂) :
    WeierstrassCurve.Affine.Point.some x y₁ first =
        WeierstrassCurve.Affine.Point.some x y₂ second ∨
      WeierstrassCurve.Affine.Point.some x y₁ first =
        -(WeierstrassCurve.Affine.Point.some x y₂ second) := by
  rcases same_x_y_or_neg a b x y₁ y₂ first second with equal | opposite
  · left
    apply groupAffine_injective a b
    simp [groupAffine, equal]
  · right
    apply groupAffine_injective a b
    rw [WeierstrassCurve.Affine.Point.neg_some]
    simp [groupAffine, WeierstrassCurve.Affine.negY,
      shortCurve, opposite]

/-- A finite point killed by an odd scalar cannot lie on the vertical
    y=0 locus: such a point would be its own negative and have order two. -/
theorem odd_torsion_y_nonzero [DecidableEq K] (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular x y)
    (n : Nat) (odd : Odd n)
    (torsion : n • (WeierstrassCurve.Affine.Point.some x y point) = 0) :
    y ≠ 0 := by
  intro zeroY
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y point
  have selfNeg : P = -P := by
    apply groupAffine_injective a b
    change groupAffine a b
      (WeierstrassCurve.Affine.Point.some x y point) =
        groupAffine a b
          (-WeierstrassCurve.Affine.Point.some x y point)
    rw [WeierstrassCurve.Affine.Point.neg_some]
    simp [groupAffine, WeierstrassCurve.Affine.negY,
      shortCurve, zeroY]
  have twiceZero : P + P = 0 := by
    calc
      P + P = P + -P := by rw [← selfNeg]
      _ = 0 := add_neg_cancel P
  obtain ⟨k, hk⟩ := odd
  have nform : n = 2 * k + 1 := by omega
  change n • P = 0 at torsion
  rw [nform, add_nsmul, mul_nsmul] at torsion
  simp only [two_nsmul, one_nsmul, twiceZero, nsmul_zero,
    zero_add] at torsion
  exact (by simp [P] at torsion)

/-- Exact finite two-to-one counting for an involutive x-fiber map. The
    geometric lemmas above provide its fiber condition on odd torsion. -/
theorem card_eq_twice_card_image {A B : Type*}
    [DecidableEq A] [DecidableEq B]
    (points : Finset A) (abscissa : A → B) (opposite : A → A)
    (closed : ∀ point ∈ points, opposite point ∈ points)
    (different : ∀ point ∈ points, opposite point ≠ point)
    (sameAbscissa : ∀ point ∈ points,
      abscissa (opposite point) = abscissa point)
    (fiber : ∀ point ∈ points, ∀ other ∈ points,
      abscissa other = abscissa point →
        other = point ∨ other = opposite point) :
    points.card = 2 * (points.image abscissa).card := by
  have fiberTwo (value : B) (member : value ∈ points.image abscissa) :
      (points.filter (fun point => abscissa point = value)).card = 2 := by
    obtain ⟨point, pointMember, rfl⟩ := Finset.mem_image.mp member
    have fiberEq : points.filter
        (fun other => abscissa other = abscissa point) =
        {point, opposite point} := by
      ext other
      constructor
      · intro member
        have inPoints := (Finset.mem_filter.mp member).1
        have same := (Finset.mem_filter.mp member).2
        rcases fiber point pointMember other inPoints same with equal | equal
        · simp [equal]
        · simp [equal]
      · intro member
        rcases Finset.mem_insert.mp member with equal | equal
        · subst other
          exact Finset.mem_filter.mpr ⟨pointMember, rfl⟩
        · have otherEq : other = opposite point :=
            Finset.mem_singleton.mp equal
          subst other
          exact Finset.mem_filter.mpr
            ⟨closed point pointMember, sameAbscissa point pointMember⟩
    rw [fiberEq]
    simp [Ne.symm (different point pointMember)]
  rw [Finset.card_eq_sum_card_image abscissa points]
  calc
    ∑ b ∈ points.image abscissa,
        (points.filter (fun a => abscissa a = b)).card =
        ∑ _b ∈ points.image abscissa, 2 := by
          apply Finset.sum_congr rfl
          intro b member
          exact fiberTwo b member
    _ = 2 * (points.image abscissa).card := by simp [mul_comm]

/-- The x-coordinate of a finite point, with `none` at infinity. -/
def pointX (a b : K) (point : (shortCurve a b).Point) : Option K :=
  (groupAffine a b point).map Prod.fst

def xCoord (a b : K) (point : (shortCurve a b).Point) : K :=
  (pointX a b point).getD 0

theorem pointX_neg [DecidableEq K] (a b : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    pointX a b (-point) = pointX a b point := by
  cases point with
  | zero =>
      change pointX a b (-(0 : (shortCurve a b).Point)) =
        pointX a b 0
      rw [neg_zero]
  | some x y h =>
      rw [WeierstrassCurve.Affine.Point.neg_some]
      simp [pointX, groupAffine]

/-- The short-curve x-coordinate has no fibers beyond the two signs. -/
theorem pointX_fiber_eq_or_neg [DecidableEq K] (a b : K)
    [(shortCurve a b).IsElliptic]
    (first second : (shortCurve a b).Point)
    (firstFinite : first ≠ 0) (secondFinite : second ≠ 0)
    (sameX : pointX a b first = pointX a b second) :
    first = second ∨ first = -second := by
  cases first with
  | zero => exact False.elim (firstFinite rfl)
  | some x y firstProof =>
      cases second with
      | zero => exact False.elim (secondFinite rfl)
      | some x' y' secondProof =>
          have equalX : x = x' := by
            simpa [pointX, groupAffine] using sameX
          subst x'
          exact same_x_points_eq_or_neg a b x y y' firstProof secondProof

theorem xCoord_neg [DecidableEq K] (a b : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    xCoord a b (-point) = xCoord a b point := by
  simp [xCoord, pointX_neg]

theorem xCoord_fiber_eq_or_neg [DecidableEq K] (a b : K)
    [(shortCurve a b).IsElliptic]
    (first second : (shortCurve a b).Point)
    (firstFinite : first ≠ 0) (secondFinite : second ≠ 0)
    (sameX : xCoord a b first = xCoord a b second) :
    first = second ∨ first = -second := by
  apply pointX_fiber_eq_or_neg a b first second firstFinite secondFinite
  cases first with
  | zero => exact False.elim (firstFinite rfl)
  | some x y firstProof =>
      cases second with
      | zero => exact False.elim (secondFinite rfl)
      | some x' y' secondProof =>
          simpa [xCoord, pointX, groupAffine] using sameX

/-- An odd-torsion element cannot be fixed by negation unless it is zero. -/
theorem odd_torsion_not_self_neg {G : Type*} [AddCommGroup G]
    (point : G) (n : Nat) (odd : Odd n)
    (nonzero : point ≠ 0) (torsion : n • point = 0) :
    -point ≠ point := by
  intro fixed
  have twiceZero : point + point = 0 := by
    calc
      point + point = point + -point :=
        congrArg (point + ·) fixed.symm
      _ = 0 := add_neg_cancel point
  obtain ⟨k, hk⟩ := odd
  have nform : n = 2 * k + 1 := by omega
  rw [nform, add_nsmul, mul_nsmul] at torsion
  simp only [two_nsmul, one_nsmul, twiceZero, nsmul_zero,
    zero_add] at torsion
  exact nonzero torsion

/-- Any finite negation-closed collection of nonzero odd-torsion points
    has exactly two points per x-coordinate. -/
theorem finite_odd_torsion_x_count [DecidableEq K] (a b : K)
    [(shortCurve a b).IsElliptic]
    (points : Finset (shortCurve a b).Point)
    (n : Nat) (odd : Odd n)
    (torsion : ∀ point ∈ points, point ≠ 0 ∧ n • point = 0)
    (closed : ∀ point ∈ points, -point ∈ points) :
    points.card = 2 * (points.image (xCoord a b)).card := by
  apply card_eq_twice_card_image points (xCoord a b) Neg.neg
  · exact closed
  · intro point member
    have conditions := torsion point member
    exact odd_torsion_not_self_neg point n odd conditions.1 conditions.2
  · intro point _
    exact xCoord_neg a b point
  · intro point pointMember other otherMember same
    exact xCoord_fiber_eq_or_neg a b other point
      (torsion other otherMember).1 (torsion point pointMember).1 same

/-- A finite set of x-values and at most two points per x already imply
    finiteness of the point family. -/
theorem finite_of_finite_image_pair_fibers {A B : Type*}
    (points : Set A) (abscissa : A → B) (opposite : A → A)
    (imageFinite : (abscissa '' points).Finite)
    (fiber : ∀ point ∈ points, ∀ other ∈ points,
      abscissa other = abscissa point →
        other = point ∨ other = opposite point) :
    points.Finite := by
  apply Set.Finite.of_finite_fibers abscissa imageFinite
  intro value member
  obtain ⟨point, pointMember, rfl⟩ := member
  have pairFinite : ({point, opposite point} : Set A).Finite :=
    (Set.finite_singleton (opposite point)).insert point
  apply pairFinite.subset
  intro other otherMember
  have inPoints : other ∈ points := otherMember.1
  have same : abscissa other = abscissa point := by
    simpa using otherMember.2
  rcases fiber point pointMember other inPoints same with equal | equal
  · simp [equal]
  · simp [equal]

/-- A nonzero polynomial vanishing at every nonzero torsion abscissa
    makes that torsion family finite. This isolates the general division-
    polynomial identity needed for the higher odd auxiliary primes. -/
theorem torsion_finite_of_polynomial_vanishing [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (n : ℕ) (psi : Polynomial K) (nonzeroPsi : psi ≠ 0)
    (vanishes : ∀ point : (shortCurve a b).Point,
      point ≠ 0 → n • point = 0 → psi.eval (xCoord a b point) = 0) :
    ({point : (shortCurve a b).Point |
      point ≠ 0 ∧ n • point = 0} : Set _).Finite := by
  let torsion : Set (shortCurve a b).Point :=
    {point | point ≠ 0 ∧ n • point = 0}
  have rootsFinite : ({x : K | psi.eval x = 0} : Set K).Finite := by
    simpa only [Polynomial.IsRoot] using
      (Polynomial.finite_setOfPred_isRoot nonzeroPsi)
  have imageFinite : (xCoord a b '' torsion).Finite := by
    apply rootsFinite.subset
    intro x member
    obtain ⟨point, pointMember, rfl⟩ := member
    exact vanishes point pointMember.1 pointMember.2
  exact finite_of_finite_image_pair_fibers torsion (xCoord a b)
    Neg.neg imageFinite (by
      intro point pointMember other otherMember same
      exact xCoord_fiber_eq_or_neg a b other point
        otherMember.1 pointMember.1 same)

/-- If a finite collection is exactly the set of x-coordinates of
    nonzero odd torsion, the entire torsion family is finite and has
    twice as many points. This is the reusable counting step between
    division-polynomial roots and the full Schoof torsion kernel. -/
theorem odd_torsion_card_of_exact_x_roots [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (n : ℕ) (odd : Odd n) (roots : Finset K)
    (vanishes : ∀ point : (shortCurve a b).Point,
      point ≠ 0 → n • point = 0 → xCoord a b point ∈ roots)
    (lifts : ∀ x ∈ roots,
      ∃ point : (shortCurve a b).Point,
        point ≠ 0 ∧ n • point = 0 ∧ xCoord a b point = x) :
    ∃ finite : ({point : (shortCurve a b).Point |
        point ≠ 0 ∧ n • point = 0} : Set _).Finite,
      finite.toFinset.card = 2 * roots.card := by
  let torsion : Set (shortCurve a b).Point :=
    {point | point ≠ 0 ∧ n • point = 0}
  have imageFinite : (xCoord a b '' torsion).Finite := by
    apply roots.finite_toSet.subset
    intro x member
    obtain ⟨point, pointMember, rfl⟩ := member
    exact vanishes point pointMember.1 pointMember.2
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
    constructor
    · intro negZero
      exact nonzero (neg_eq_zero.mp negZero)
    · simpa using congrArg Neg.neg killed
  have imageEq : points.image (xCoord a b) = roots := by
    ext x
    constructor
    · intro member
      obtain ⟨point, pointMember, rfl⟩ := Finset.mem_image.mp member
      obtain ⟨nonzero, killed⟩ := sound point pointMember
      exact vanishes point nonzero killed
    · intro member
      obtain ⟨point, nonzero, killed, equal⟩ := lifts x member
      apply Finset.mem_image.mpr
      exact ⟨point, finite.mem_toFinset.mpr ⟨nonzero, killed⟩, equal⟩
  refine ⟨finite, ?_⟩
  calc
    points.card = 2 * (points.image (xCoord a b)).card :=
      finite_odd_torsion_x_count a b points n odd sound closed
    _ = 2 * roots.card := by rw [imageEq]

/-- From the two actual mathematical obligations for odd torsion—
    polynomial vanishing and the `n²-1` nonzero point count—construct the
    full distinct-root family needed by the Schoof derivative check. -/
theorem full_roots_of_odd_torsion [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (n : ℕ) (odd : Odd n) (psi : Polynomial K)
    (nonzeroPsi : psi ≠ 0)
    (vanishes : ∀ point : (shortCurve a b).Point,
      point ≠ 0 → n • point = 0 → psi.eval (xCoord a b point) = 0)
    (full : ({point : (shortCurve a b).Point |
      point ≠ 0 ∧ n • point = 0} : Set _).ncard = n ^ 2 - 1) :
    ∃ roots : Finset K,
      (∀ x ∈ roots, psi.eval x = 0) ∧
        (n ^ 2 - 1) / 2 ≤ roots.card := by
  classical
  let torsion : Set (shortCurve a b).Point :=
    {point | point ≠ 0 ∧ n • point = 0}
  let finite : torsion.Finite :=
    torsion_finite_of_polynomial_vanishing a b n psi nonzeroPsi vanishes
  let points := finite.toFinset
  let roots := points.image (xCoord a b)
  have sound : ∀ point ∈ points, point ≠ 0 ∧ n • point = 0 := by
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
  have paired := finite_odd_torsion_x_count a b points n odd sound closed
  have pointsCard : points.card = n ^ 2 - 1 := by
    rw [← Set.ncard_eq_toFinset_card torsion finite]
    exact full
  refine ⟨roots, ?_, ?_⟩
  · intro x member
    obtain ⟨point, pointMember, rfl⟩ := Finset.mem_image.mp member
    obtain ⟨nonzero, order⟩ := sound point pointMember
    exact vanishes point nonzero order
  · change (n ^ 2 - 1) / 2 ≤ (points.image (xCoord a b)).card
    rw [pointsCard] at paired
    omega

end Cryptopals.SchoofTorsionFibers
