import ConcreteChallenge60Sign

/-! Scalar geometry of the published prime-order Montgomery base subgroup.
    These facts rule out the exceptional affine cases needed by the reusable
    projective ladder-step theorem. -/
namespace Cryptopals.ConcreteChallenge60ScalarGeometry

open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteChallenge60Sign
open Cryptopals.MontgomeryLadder

private abbrev MPoint :=
  (Cryptopals.MontgomeryLadder.curve (534 : F)).Point

theorem scalar_injective :
    Set.InjOn (fun n : Nat => n • publishedMontgomeryBase)
      (Set.Iio challenge60Order) := by
  simpa [publishedMontgomeryBase_exact_order] using
    (nsmul_injOn_Iio_addOrderOf (x := publishedMontgomeryBase))

/-- The published base subgroup's scalar arithmetic is exactly periodic at
    its kernel-certified prime order, including values beyond one full turn. -/
theorem scalar_mod_order (n : Nat) :
    (n % challenge60Order) • publishedMontgomeryBase =
      n • publishedMontgomeryBase := by
  simpa [publishedMontgomeryBase_exact_order] using
    (mod_addOrderOf_nsmul publishedMontgomeryBase n)

theorem scalar_residue_zero (n : Nat)
    (residue : n % challenge60Order = 0) :
    n • publishedMontgomeryBase = 0 := by
  rw [← scalar_mod_order n, residue]
  simp

theorem scalar_residue_last (n : Nat)
    (residue : n % challenge60Order = challenge60Order - 1) :
    n • publishedMontgomeryBase = -publishedMontgomeryBase ∧
      (n + 1) • publishedMontgomeryBase = 0 := by
  have predecessor : challenge60Order - 1 + 1 = challenge60Order := by
    have positive : 0 < challenge60Order := by decide
    omega
  have orderZero : challenge60Order • publishedMontgomeryBase = 0 := by
    rw [← publishedMontgomeryBase_exact_order]
    exact addOrderOf_nsmul_eq_zero publishedMontgomeryBase
  have negative : (challenge60Order - 1) • publishedMontgomeryBase =
      -publishedMontgomeryBase := by
    have sum : (challenge60Order - 1) • publishedMontgomeryBase +
        publishedMontgomeryBase = 0 := by
      calc
        (challenge60Order - 1) • publishedMontgomeryBase +
            publishedMontgomeryBase =
            ((challenge60Order - 1) + 1) • publishedMontgomeryBase := by
              rw [add_nsmul]
              simp only [one_nsmul]
        _ = challenge60Order • publishedMontgomeryBase := by rw [predecessor]
        _ = 0 := orderZero
    exact eq_neg_iff_add_eq_zero.mpr sum
  have point : n • publishedMontgomeryBase =
      -publishedMontgomeryBase := by
    rw [← scalar_mod_order n, residue]
    exact negative
  constructor
  · exact point
  · rw [add_nsmul, point]
    simp

theorem scalar_nonzero (n : Nat)
    (positive : 0 < n) (within : n < challenge60Order) :
    n • publishedMontgomeryBase ≠ 0 := by
  intro zero
  have equal : n = 0 :=
    scalar_injective within (by decide)
      (by simpa using zero)
  omega

theorem adjacent_scalars_distinct (n : Nat)
    (nextWithin : n + 1 < challenge60Order) :
    n • publishedMontgomeryBase ≠
      (n + 1) • publishedMontgomeryBase := by
  intro equal
  have nWithin : n < challenge60Order :=
    Nat.lt_of_le_of_lt (Nat.le_succ n) nextWithin
  have indexEqual : n = n + 1 :=
    scalar_injective nWithin nextWithin equal
  omega

theorem adjacent_difference (n : Nat) :
    n • publishedMontgomeryBase -
      (n + 1) • publishedMontgomeryBase =
        -publishedMontgomeryBase := by
  rw [add_nsmul]
  simp only [one_nsmul]
  abel

theorem adjacent_difference_x (n : Nat) :
    groupX (534 : F)
      (n • publishedMontgomeryBase -
        (n + 1) • publishedMontgomeryBase) = some 4 := by
  rw [adjacent_difference, groupX_neg]
  exact publishedMontgomeryBase_groupX

/-- Adjacent multiples can have opposite signs only at the unique midpoint
    of the odd prime-order subgroup. -/
theorem adjacent_opposite_midpoint (n : Nat)
    (nextWithin : n + 1 < challenge60Order)
    (opposite : n • publishedMontgomeryBase =
      -((n + 1) • publishedMontgomeryBase)) :
    2 * n + 1 = challenge60Order := by
  have split : 2 * n + 1 = n + (n + 1) := by omega
  have sumZero : (2 * n + 1) • publishedMontgomeryBase = 0 := by
    rw [split, add_nsmul, opposite]
    exact neg_add_cancel _
  have divides : challenge60Order ∣ 2 * n + 1 := by
    rw [← publishedMontgomeryBase_exact_order]
    exact (addOrderOf_dvd_iff_nsmul_eq_zero).mpr sumZero
  obtain ⟨k, equal⟩ := divides
  have belowTwice : 2 * n + 1 < 2 * challenge60Order := by omega
  have kNonzero : k ≠ 0 := by
    intro zero
    simp [zero] at equal
  have kLessTwo : k < 2 := by
    by_contra notLess
    have twoLe : 2 ≤ k := by omega
    have tooLarge : 2 * challenge60Order ≤ 2 * n + 1 := by
      rw [equal]
      simpa [mul_comm] using Nat.mul_le_mul_right challenge60Order twoLe
    omega
  have kOne : k = 1 := by omega
  simpa [kOne] using equal

theorem adjacent_sum_zero_iff_midpoint (n : Nat)
    (nextWithin : n + 1 < challenge60Order) :
    n • publishedMontgomeryBase +
        (n + 1) • publishedMontgomeryBase = 0 ↔
      2 * n + 1 = challenge60Order := by
  constructor
  · intro sum
    exact adjacent_opposite_midpoint n nextWithin
      (eq_neg_iff_add_eq_zero.mpr sum)
  · intro midpoint
    rw [← add_nsmul]
    have split : n + (n + 1) = 2 * n + 1 := by omega
    rw [split, midpoint, ← publishedMontgomeryBase_exact_order]
    exact addOrderOf_nsmul_eq_zero publishedMontgomeryBase

theorem adjacent_xRep_distinct (n : Nat)
    (nextWithin : n + 1 < challenge60Order)
    (notMidpoint : 2 * n + 1 ≠ challenge60Order) :
    (n • publishedMontgomeryBase).xRep ≠
      ((n + 1) • publishedMontgomeryBase).xRep := by
  intro sameX
  rcases WeierstrassCurve.Affine.Point.eq_or_eq_neg_of_xRep_eq_xRep
    sameX with equal | opposite
  · exact adjacent_scalars_distinct n nextWithin equal
  · exact notMidpoint (adjacent_opposite_midpoint n nextWithin opposite)

theorem scalar_double_nonzero (n : Nat)
    (positive : 0 < n) (within : n < challenge60Order) :
    (2 * n) • publishedMontgomeryBase ≠ 0 := by
  intro zero
  have divides : challenge60Order ∣ 2 * n := by
    rw [← publishedMontgomeryBase_exact_order]
    exact (addOrderOf_dvd_iff_nsmul_eq_zero).mpr zero
  have prime : challenge60Order.Prime := by
    simpa [challenge60Order] using
      PrattOrder.prime_29246302889428143187362802287225875743
  rcases (prime.dvd_mul).mp divides with dividesTwo | dividesN
  · have small : challenge60Order ≤ 2 := Nat.le_of_dvd (by decide) dividesTwo
    norm_num [challenge60Order] at small
  · have tooLarge : challenge60Order ≤ n := Nat.le_of_dvd positive dividesN
    omega

/-- A nonidentity scalar multiple of the published odd-prime-order base
    cannot be a point of order two, hence has nonzero affine y-coordinate. -/
theorem scalar_finite_nonvertical (n : Nat)
    (positive : 0 < n) (within : n < challenge60Order)
    (x y : F) (proof :
      (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x y)
    (point : n • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x y proof) :
    y ≠ 0 := by
  intro zeroY
  subst y
  have vertical :
      (WeierstrassCurve.Affine.Point.some x 0 proof : MPoint) +
        WeierstrassCurve.Affine.Point.some x 0 proof = 0 := by
    exact WeierstrassCurve.Affine.Point.add_self_of_Y_eq
      (by simp [Cryptopals.MontgomeryLadder.curve,
        WeierstrassCurve.Affine.negY])
  have doubleZero : (2 * n) • publishedMontgomeryBase = 0 := by
    rw [two_mul, add_nsmul, point]
    exact vertical
  exact scalar_double_nonzero n positive within doubleZero

/-- For every non-midpoint adjacent scalar pair, the only hypotheses left
    for the concrete regular ladder step are valid finite projective
    representations. The group-order and curve exceptions are discharged. -/
theorem adjacent_regular_step (n : Nat) (bit : Bool)
    (positive : 0 < n) (nextWithin : n + 1 < challenge60Order)
    (notMidpoint : 2 * n + 1 ≠ challenge60Order)
    (X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ : F)
    (left : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₁ y₁)
    (right : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₂ y₂)
    (leftPoint : n • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₁ y₁ left)
    (rightPoint : (n + 1) • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₂ y₂ right)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂) :
    let coordinates := ladderStepHost (534 : F) 4 bit ((X₁, Z₁), (X₂, Z₂))
    let points := abstractStep bit
      (n • publishedMontgomeryBase, (n + 1) • publishedMontgomeryBase)
    projectiveX coordinates.1 = groupX (534 : F) points.1 ∧
      projectiveX coordinates.2 = groupX (534 : F) points.2 := by
  have distinct : x₁ ≠ x₂ := by
    intro sameX
    have impossible := adjacent_xRep_distinct n nextWithin notMidpoint
    apply impossible
    rw [leftPoint, rightPoint]
    simp [WeierstrassCurve.Affine.Point.xRep_some, sameX]
  have leftNonvertical : y₁ ≠ 0 :=
    scalar_finite_nonvertical n positive (by omega) x₁ y₁ left leftPoint
  have rightNonvertical : y₂ ≠ 0 :=
    scalar_finite_nonvertical (n + 1) (by omega) nextWithin
      x₂ y₂ right rightPoint
  have difference : groupX (534 : F)
      ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) -
        (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) = some 4 := by
    simpa only [leftPoint, rightPoint] using adjacent_difference_x n
  rw [leftPoint, rightPoint]
  exact ladderStepHost_regular (534 : F) 4 X₁ Z₁ X₂ Z₂
    x₁ y₁ x₂ y₂ bit leftFinite rightFinite leftRepresents rightRepresents
    left right distinct (by decide) leftNonvertical rightNonvertical
    (by decide) difference

/-- A pre-wraparound step also handles the unique equal-x midpoint via the
    opposite-point branch of the differential-addition formula. -/
theorem adjacent_step (n : Nat) (bit : Bool)
    (positive : 0 < n) (nextWithin : n + 1 < challenge60Order)
    (X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ : F)
    (left : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₁ y₁)
    (right : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₂ y₂)
    (leftPoint : n • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₁ y₁ left)
    (rightPoint : (n + 1) • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₂ y₂ right)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂) :
    let coordinates := ladderStepHost (534 : F) 4 bit ((X₁, Z₁), (X₂, Z₂))
    let points := abstractStep bit
      (n • publishedMontgomeryBase, (n + 1) • publishedMontgomeryBase)
    projectiveX coordinates.1 = groupX (534 : F) points.1 ∧
      projectiveX coordinates.2 = groupX (534 : F) points.2 := by
  by_cases midpoint : 2 * n + 1 = challenge60Order
  · have sum : n • publishedMontgomeryBase +
        (n + 1) • publishedMontgomeryBase = 0 := by
      rw [← add_nsmul]
      have split : n + (n + 1) = 2 * n + 1 := by omega
      rw [split, midpoint, ← publishedMontgomeryBase_exact_order]
      exact addOrderOf_nsmul_eq_zero publishedMontgomeryBase
    have opposite : n • publishedMontgomeryBase =
        -((n + 1) • publishedMontgomeryBase) :=
      eq_neg_iff_add_eq_zero.mpr sum
    rw [leftPoint, rightPoint, WeierstrassCurve.Affine.Point.neg_some] at opposite
    have same : x₁ = x₂ ∧
        y₁ = (Cryptopals.MontgomeryLadder.curve (534 : F)).negY x₂ y₂ := by
      simpa only [WeierstrassCurve.Affine.Point.some.injEq] using opposite
    cases same.1
    have leftNonvertical : y₁ ≠ 0 :=
      scalar_finite_nonvertical n positive (by omega) x₁ y₁ left leftPoint
    have rightNonvertical : y₂ ≠ 0 :=
      scalar_finite_nonvertical (n + 1) (by omega) nextWithin
        x₁ y₂ right rightPoint
    rw [leftPoint, rightPoint]
    exact ladderStepHost_opposite (534 : F) 4 X₁ Z₁ X₂ Z₂
      x₁ y₁ y₂ bit leftFinite rightFinite leftRepresents rightRepresents
      left right same.2 (by decide) leftNonvertical rightNonvertical
  · exact adjacent_regular_step n bit positive nextWithin midpoint
      X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ left right leftPoint rightPoint
      leftFinite rightFinite leftRepresents rightRepresents

/-- At the sole equal-x adjacent pair, a zero numerator would imply the
    doubled point has x-coordinate zero. But its double is the negative base,
    whose certified x-coordinate is four. -/
theorem midpoint_x_not_unit_root (n : Nat)
    (positive : 0 < n) (within : n < challenge60Order)
    (midpoint : 2 * n + 1 = challenge60Order)
    (x y : F)
    (proof : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x y)
    (point : n • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x y proof) :
    x ^ 2 ≠ 1 := by
  have orderZero : (2 * n + 1) • publishedMontgomeryBase = 0 := by
    rw [midpoint, ← publishedMontgomeryBase_exact_order]
    exact addOrderOf_nsmul_eq_zero publishedMontgomeryBase
  have doubled : (n • publishedMontgomeryBase) +
      (n • publishedMontgomeryBase) = -publishedMontgomeryBase := by
    have sum : (2 * n) • publishedMontgomeryBase +
        publishedMontgomeryBase = 0 := by
      simpa [add_nsmul] using orderZero
    have opposite := eq_neg_iff_add_eq_zero.mpr sum
    simpa [two_mul, add_nsmul] using opposite
  have doubledX : groupX (534 : F)
      ((n • publishedMontgomeryBase) +
        (n • publishedMontgomeryBase)) = some 4 := by
    rw [doubled, groupX_neg]
    exact publishedMontgomeryBase_groupX
  have nonvertical := scalar_finite_nonvertical n positive within
    x y proof point
  have step := doubleXZ_projectiveX_eq_groupX_nonvertical
    (534 : F) x 1 x y one_ne_zero (by simp) proof (by decide)
    nonvertical
  rw [← point, doubledX] at step
  obtain ⟨_, ratio⟩ := projectiveX_eq_some _ 4 step
  intro square
  have numerator : (doubleXZ (534 : F) (x, 1)).1 = 0 := by
    have product : x * x = 1 := by simpa [pow_two] using square
    simp [doubleXZ, product]
  rw [numerator] at ratio
  simp only [zero_div] at ratio
  exact (show (4 : F) ≠ 0 by decide) ratio.symm

/-- The subgroup midpoint produces a valid (nonzero-X) projective infinity,
    so a subsequent ladder step may safely consume it. -/
theorem midpoint_addition_valid_infinity (n : Nat)
    (positive : 0 < n) (nextWithin : n + 1 < challenge60Order)
    (midpoint : 2 * n + 1 = challenge60Order)
    (X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ : F)
    (left : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₁ y₁)
    (right : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₂ y₂)
    (leftPoint : n • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₁ y₁ left)
    (rightPoint : (n + 1) • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₂ y₂ right)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂) :
    (differentialAddXZ 4 (X₁, Z₁) (X₂, Z₂)).2 = 0 ∧
      (differentialAddXZ 4 (X₁, Z₁) (X₂, Z₂)).1 ≠ 0 := by
  have sum : n • publishedMontgomeryBase +
      (n + 1) • publishedMontgomeryBase = 0 := by
    rw [← add_nsmul]
    have split : n + (n + 1) = 2 * n + 1 := by omega
    rw [split, midpoint, ← publishedMontgomeryBase_exact_order]
    exact addOrderOf_nsmul_eq_zero publishedMontgomeryBase
  have opposite : n • publishedMontgomeryBase =
      -((n + 1) • publishedMontgomeryBase) :=
    eq_neg_iff_add_eq_zero.mpr sum
  rw [leftPoint, rightPoint, WeierstrassCurve.Affine.Point.neg_some] at opposite
  have same : x₁ = x₂ := by
    have coordinates : x₁ = x₂ ∧
        y₁ = (Cryptopals.MontgomeryLadder.curve (534 : F)).negY x₂ y₂ := by
      simpa only [WeierstrassCurve.Affine.Point.some.injEq] using opposite
    exact coordinates.1
  cases same
  exact differentialAddXZ_same_x_valid_infinity 4 X₁ Z₁ X₂ Z₂ x₁
    leftFinite rightFinite leftRepresents rightRepresents
    (midpoint_x_not_unit_root n positive (by omega) midpoint x₁ y₁ left
      leftPoint)

/-- Every adjacent finite pair in the prime-order subgroup yields a valid
    differential-addition output, whether its x-coordinates differ or it is
    the unique opposite-point midpoint. -/
theorem adjacent_differential_nondegenerate (n : Nat)
    (positive : 0 < n) (nextWithin : n + 1 < challenge60Order)
    (X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ : F)
    (left : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₁ y₁)
    (right : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₂ y₂)
    (leftPoint : n • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₁ y₁ left)
    (rightPoint : (n + 1) • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₂ y₂ right)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂) :
    (differentialAddXZ 4 (X₁, Z₁) (X₂, Z₂)).1 ≠ 0 ∨
      (differentialAddXZ 4 (X₁, Z₁) (X₂, Z₂)).2 ≠ 0 := by
  by_cases same : x₁ = x₂
  · have sameX : (n • publishedMontgomeryBase).xRep =
        ((n + 1) • publishedMontgomeryBase).xRep := by
      rw [leftPoint, rightPoint]
      simp [WeierstrassCurve.Affine.Point.xRep_some, same]
    rcases WeierstrassCurve.Affine.Point.eq_or_eq_neg_of_xRep_eq_xRep
      sameX with equal | opposite
    · exact False.elim (adjacent_scalars_distinct n nextWithin equal)
    · have midpoint := adjacent_opposite_midpoint n nextWithin opposite
      exact Or.inl (midpoint_addition_valid_infinity n positive nextWithin
        midpoint X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ left right
        leftPoint rightPoint leftFinite rightFinite
        leftRepresents rightRepresents).2
  · exact Or.inr (differentialAddXZ_distinct_valid_finite 4
      X₁ Z₁ X₂ Z₂ x₁ x₂ (by decide) leftFinite rightFinite
      leftRepresents rightRepresents same)

/-- At the subgroup's last residue, the pair is `(-B, 0)`. The dual
    infinity-right host theorem handles both next bits without assuming a
    normalized infinity coordinate. -/
theorem subgroup_wrap_step (n : Nat) (bit : Bool)
    (residue : n % challenge60Order = challenge60Order - 1)
    (X Z infinityX x y : F)
    (left : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x y)
    (leftPoint : n • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x y left)
    (finite : Z ≠ 0) (leftRepresents : X / Z = x)
    (infinityValid : infinityX ≠ 0) :
    let coordinates := ladderStepHost (534 : F) 4 bit
      ((X, Z), (infinityX, 0))
    let points := abstractStep bit
      (n • publishedMontgomeryBase, (n + 1) • publishedMontgomeryBase)
    projectiveX coordinates.1 = groupX (534 : F) points.1 ∧
      projectiveX coordinates.2 = groupX (534 : F) points.2 := by
  obtain ⟨negative, rightZero⟩ := scalar_residue_last n residue
  have coordinate : groupX (534 : F)
      (n • publishedMontgomeryBase) = some 4 := by
    rw [negative, groupX_neg]
    exact publishedMontgomeryBase_groupX
  rw [leftPoint] at coordinate
  have xEqual : x = 4 :=
    Option.some.inj (by simpa [groupX] using coordinate)
  cases xEqual
  rw [leftPoint, rightZero]
  exact ladderStepHost_infinity_right_scaled (534 : F) 4
    X Z infinityX y bit left finite leftRepresents infinityValid
    (by decide) (by decide)

/-- After a full subgroup turn, the state has a valid scaled infinity on the
    left and the base point on the right. -/
theorem subgroup_zero_step (n : Nat) (bit : Bool)
    (residue : n % challenge60Order = 0)
    (infinityX X Z x y : F)
    (right : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x y)
    (rightPoint : (n + 1) • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x y right)
    (infinityValid : infinityX ≠ 0)
    (finite : Z ≠ 0) (rightRepresents : X / Z = x) :
    let coordinates := ladderStepHost (534 : F) 4 bit
      ((infinityX, 0), (X, Z))
    let points := abstractStep bit
      (n • publishedMontgomeryBase, (n + 1) • publishedMontgomeryBase)
    projectiveX coordinates.1 = groupX (534 : F) points.1 ∧
      projectiveX coordinates.2 = groupX (534 : F) points.2 := by
  have zeroPoint := scalar_residue_zero n residue
  have rightBase : (n + 1) • publishedMontgomeryBase =
      publishedMontgomeryBase := by
    rw [add_nsmul, zeroPoint]
    simp
  have coordinate : groupX (534 : F)
      ((n + 1) • publishedMontgomeryBase) = some 4 := by
    rw [rightBase]
    exact publishedMontgomeryBase_groupX
  rw [rightPoint] at coordinate
  have xEqual : x = 4 :=
    Option.some.inj (by simpa [groupX] using coordinate)
  cases xEqual
  rw [zeroPoint, rightPoint]
  exact ladderStepHost_infinity_left_scaled (534 : F) 4
    infinityX X Z y bit right infinityValid finite rightRepresents
    (by decide) (by decide)

/-- Every interior residue, even after arbitrarily many subgroup turns,
    reuses the certified adjacent-pair step, including the midpoint. -/
theorem subgroup_interior_step (n : Nat) (bit : Bool)
    (positive : 0 < n % challenge60Order)
    (nextWithin : n % challenge60Order + 1 < challenge60Order)
    (X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ : F)
    (left : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₁ y₁)
    (right : (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular x₂ y₂)
    (leftPoint : n • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₁ y₁ left)
    (rightPoint : (n + 1) • publishedMontgomeryBase =
      WeierstrassCurve.Affine.Point.some x₂ y₂ right)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂) :
    let coordinates := ladderStepHost (534 : F) 4 bit ((X₁, Z₁), (X₂, Z₂))
    let points := abstractStep bit
      (n • publishedMontgomeryBase, (n + 1) • publishedMontgomeryBase)
    projectiveX coordinates.1 = groupX (534 : F) points.1 ∧
      projectiveX coordinates.2 = groupX (534 : F) points.2 := by
  let residue := n % challenge60Order
  have leftSame : residue • publishedMontgomeryBase =
      n • publishedMontgomeryBase := scalar_mod_order n
  have rightSame : (residue + 1) • publishedMontgomeryBase =
      (n + 1) • publishedMontgomeryBase := by
    calc
      (residue + 1) • publishedMontgomeryBase =
          residue • publishedMontgomeryBase + publishedMontgomeryBase := by
            rw [add_nsmul]
            simp
      _ = n • publishedMontgomeryBase + publishedMontgomeryBase := by
        rw [leftSame]
      _ = (n + 1) • publishedMontgomeryBase := by
        rw [add_nsmul]
        simp
  have step := adjacent_step residue bit positive nextWithin
    X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ left right
    (leftSame.trans leftPoint) (rightSame.trans rightPoint)
    leftFinite rightFinite leftRepresents rightRepresents
  simpa only [leftSame, rightSame] using step

/-- The exact published scalar's 129 processed prefixes all remain below the
    base order and avoid its sole adjacent-x midpoint exception. -/
theorem published_prefixes_regular :
    ∀ n ∈ (msbBits 21483256643308447154063720556140949517 128).scanl
        extendPrefix 0,
      n + 1 < challenge60Order ∧ 2 * n + 1 ≠ challenge60Order := by
  decide +kernel

private abbrev ProjectiveState := (F × F) × (F × F)

/-- The stronger infinity case prevents `(0,0)` from masquerading as the
    identity; positive prefixes use both actual Mathlib group x-coordinates. -/
def Represents (index : Nat) (state : ProjectiveState) : Prop :=
  (index = 0 ∧ state.1 = (1, 0) ∧ state.2.2 ≠ 0 ∧
    state.2.1 / state.2.2 = 4) ∨
  (0 < index ∧ projectiveX state.1 =
      groupX (534 : F) (index • publishedMontgomeryBase) ∧
    projectiveX state.2 =
      groupX (534 : F) ((index + 1) • publishedMontgomeryBase))

def SafePrefix (index : Nat) : Prop :=
  index + 1 < challenge60Order

theorem initial_represents :
    Represents 0 ((1, 0), (4, 1)) := by
  left
  norm_num

theorem base_exists :
    ∃ y : F, ∃ proof :
      (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular 4 y,
      publishedMontgomeryBase =
        WeierstrassCurve.Affine.Point.some 4 y proof := by
  cases basePoint : publishedMontgomeryBase with
  | zero =>
      have coordinate := publishedMontgomeryBase_groupX
      rw [basePoint] at coordinate
      simp [groupX] at coordinate
  | some x y proof =>
      have coordinate := publishedMontgomeryBase_groupX
      rw [basePoint] at coordinate
      have xEqual : x = 4 := by
        exact Option.some.inj (by simpa [groupX] using coordinate)
      subst x
      exact ⟨y, proof, rfl⟩

/-- Each safe scalar prefix preserves an actual affine-group representation
    through the host's projective ladder update. -/
theorem represents_step (index : Nat) (state : ProjectiveState)
    (bit : Bool) (valid : SafePrefix index)
    (represents : Represents index state) :
    Represents (extendPrefix index bit)
      (ladderStepHost (534 : F) 4 bit state) := by
  rcases represents with ⟨zero, left, rightFinite, rightX⟩ |
    ⟨positive, leftX, rightX⟩
  · subst index
    obtain ⟨y, baseProof, basePoint⟩ := base_exists
    have step := ladderStepHost_infinity_left (534 : F) 4
      state.2.1 state.2.2 y bit baseProof rightFinite rightX
      (by decide) (by decide)
    have canonical : state = ((1, 0), state.2) := Prod.ext left rfl
    rw [canonical] at step ⊢
    rw [← basePoint] at step
    have tracked : abstractStep bit (0, publishedMontgomeryBase) =
        (extendPrefix 0 bit • publishedMontgomeryBase,
          (extendPrefix 0 bit + 1) • publishedMontgomeryBase) := by
      simpa using abstractStep_tracks_prefix
        publishedMontgomeryBase 0 bit
    dsimp only at step
    rw [tracked] at step
    cases bit with
    | false =>
        left
        have nextFinite :
            (ladderStepHost (534 : F) 4 false ((1, 0), state.2)).2.2 ≠ 0 ∧
            (ladderStepHost (534 : F) 4 false ((1, 0), state.2)).2.1 /
              (ladderStepHost (534 : F) 4 false ((1, 0), state.2)).2.2 = 4 := by
          have output : projectiveX
              (ladderStepHost (534 : F) 4 false ((1, 0), state.2)).2 =
              some 4 := by
            simpa [extendPrefix, bitValue,
              publishedMontgomeryBase_groupX] using step.2
          exact projectiveX_eq_some _ 4 output
        refine ⟨?_, ?_, nextFinite.1, nextFinite.2⟩
        · rfl
        · simp [ladderStepHost_branches, doubleXZ]
    | true =>
        right
        refine ⟨by simp [extendPrefix, bitValue], ?_, ?_⟩
        · simpa [extendPrefix, bitValue] using step.1
        · simpa [extendPrefix, bitValue] using step.2
  · have nWithin : index < challenge60Order := by
      dsimp [SafePrefix] at valid
      omega
    have leftNonzero := scalar_nonzero index positive nWithin
    have rightNonzero := scalar_nonzero (index + 1) (by omega) valid
    cases leftPoint : index • publishedMontgomeryBase with
    | zero => exact False.elim (leftNonzero leftPoint)
    | some x₁ y₁ leftProof =>
      cases rightPoint : (index + 1) • publishedMontgomeryBase with
      | zero => exact False.elim (rightNonzero rightPoint)
      | some x₂ y₂ rightProof =>
        have leftCoordinate : projectiveX state.1 = some x₁ := by
          simpa [leftPoint, groupX] using leftX
        have rightCoordinate : projectiveX state.2 = some x₂ := by
          simpa [rightPoint, groupX] using rightX
        obtain ⟨leftFinite, leftRatio⟩ :=
          projectiveX_eq_some state.1 x₁ leftCoordinate
        obtain ⟨rightFinite, rightRatio⟩ :=
          projectiveX_eq_some state.2 x₂ rightCoordinate
        have step := adjacent_step index bit positive valid
          state.1.1 state.1.2 state.2.1 state.2.2 x₁ y₁ x₂ y₂
          leftProof rightProof leftPoint rightPoint
          leftFinite rightFinite leftRatio rightRatio
        have tracked := abstractStep_tracks_prefix
          publishedMontgomeryBase index bit
        right
        refine ⟨by simp [extendPrefix, bitValue]; omega, ?_, ?_⟩
        · simpa only [tracked] using step.1
        · simpa only [tracked] using step.2

/-- A complete host run tracks the scalar group law whenever each processed
    prefix stays below the subgroup wraparound. The equal-x midpoint is proved. -/
theorem represents_fold (bits : List Bool) (index : Nat)
    (state : ProjectiveState) (initial : Represents index state)
    (safe : ∀ n ∈ bits.scanl extendPrefix index, SafePrefix n) :
    Represents (bits.foldl extendPrefix index)
      (bits.foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
        state) := by
  induction bits generalizing index state with
  | nil => simpa using initial
  | cons bit rest ih =>
      have safeHead : SafePrefix index := safe index (by simp)
      have safeTail : ∀ n ∈ rest.scanl extendPrefix
          (extendPrefix index bit), SafePrefix n := by
        intro n member
        exact safe n (by simp [List.scanl_cons, member])
      simpa only [List.foldl_cons] using
        ih (extendPrefix index bit)
          (ladderStepHost (534 : F) 4 bit state)
          (represents_step index state bit safeHead initial) safeTail

theorem published_ladder_represents :
    Represents 21483256643308447154063720556140949517
      (hostLadderState (534 : F) 4
        21483256643308447154063720556140949517 128) := by
  have safe : ∀ n ∈
      (msbBits 21483256643308447154063720556140949517 128).scanl
        extendPrefix 0, SafePrefix n := by
    intro n member
    exact (published_prefixes_regular n member).1
  have run := represents_fold
    (msbBits 21483256643308447154063720556140949517 128)
    0 ((1, 0), (4, 1)) initial_represents safe
  have bounded :
      21483256643308447154063720556140949517 < 2 ^ 128 := by decide
  rw [decode_msbBits_of_lt _ 128 bounded] at run
  exact run

theorem represents_left (index : Nat) (state : ProjectiveState)
    (represents : Represents index state) :
    projectiveX state.1 =
      groupX (534 : F) (index • publishedMontgomeryBase) := by
  rcases represents with ⟨zero, left, _, _⟩ |
    ⟨_, leftX, _⟩
  · subst index
    simp [left, projectiveX, groupX]
  · exact leftX

theorem scanl_prefix_le_fold (bits : List Bool) :
    ∀ (start : Nat), ∀ n ∈ bits.scanl extendPrefix start,
      n ≤ bits.foldl extendPrefix start := by
  induction bits with
  | nil =>
      intro start n member
      have equal : n = start := by simpa using member
      exact le_of_eq equal
  | cons bit rest ih =>
      intro start n member
      simp only [List.scanl_cons, List.mem_cons] at member
      simp only [List.foldl_cons]
      rcases member with rfl | tail
      · have increasing : n ≤ extendPrefix n bit := by
          cases bit <;> simp [extendPrefix, bitValue] <;> omega
        exact increasing.trans
          (ih (extendPrefix n bit) _ (by
            cases rest <;> simp [List.scanl_cons]))
      · exact ih (extendPrefix start bit) n tail

/-- The final decoded prefix need not have a successor in the subgroup: only
    prefixes immediately before a host step require that condition. -/
def SafeRun (start : Nat) : List Bool → Prop
  | [] => True
  | bit :: rest => SafePrefix start ∧
      SafeRun (extendPrefix start bit) rest

theorem safeRun_of_final_within (bits : List Bool) :
    ∀ start : Nat,
      bits.foldl extendPrefix start < challenge60Order →
      SafeRun start bits := by
  induction bits with
  | nil =>
      intro start _
      trivial
  | cons bit rest ih =>
      intro start finalWithin
      have nextWithin :
          (rest.foldl extendPrefix (extendPrefix start bit)) <
            challenge60Order := by
        simpa only [List.foldl_cons] using finalWithin
      have nextLeFinal : extendPrefix start bit ≤
          rest.foldl extendPrefix (extendPrefix start bit) :=
        scanl_prefix_le_fold rest (extendPrefix start bit) _ (by
          cases rest <;> simp [List.scanl_cons])
      have currentSafe : SafePrefix start := by
        dsimp [SafePrefix]
        by_cases zero : start = 0
        · subst start
          decide
        · have positive : 0 < start := Nat.pos_of_ne_zero zero
          have nextLower : start + 1 ≤ extendPrefix start bit := by
            cases bit <;> simp [extendPrefix, bitValue] <;> omega
          exact lt_of_le_of_lt (nextLower.trans nextLeFinal) nextWithin
      exact ⟨currentSafe, ih (extendPrefix start bit) nextWithin⟩

theorem represents_run (bits : List Bool) :
    ∀ (index : Nat) (state : ProjectiveState),
      Represents index state → SafeRun index bits →
      Represents (bits.foldl extendPrefix index)
        (bits.foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
          state) := by
  induction bits with
  | nil =>
      intro index state initial _
      simpa using initial
  | cons bit rest ih =>
      intro index state initial safe
      obtain ⟨valid, remaining⟩ := safe
      simpa only [List.foldl_cons] using
        ih (extendPrefix index bit)
          (ladderStepHost (534 : F) 4 bit state)
          (represents_step index state bit valid initial) remaining

/-- End-to-end x-coordinate refinement for every fixed-width scalar whose
    prefixes stay below the wraparound of the published prime-order subgroup. -/
theorem hostLadderX_matches_group (scalar width : Nat)
    (bounded : scalar < 2 ^ width)
    (safe : ∀ n ∈ (msbBits scalar width).scanl extendPrefix 0,
      SafePrefix n) :
    hostLadderX (534 : F) 4 scalar width =
      (groupX (534 : F)
        (scalar • publishedMontgomeryBase)).getD 0 := by
  have run := represents_fold (msbBits scalar width) 0
    ((1, 0), (4, 1)) initial_represents safe
  rw [decode_msbBits_of_lt scalar width bounded] at run
  have coordinate := represents_left scalar _ run
  have cardLarge : 2 < Fintype.card F := by
    rw [Cryptopals.StepanovPremises.field_card]
    decide
  rw [hostLadderX, hostProjectiveX_correct cardLarge]
  exact congrArg (fun x : Option F => x.getD 0) coordinate

/-- No per-prefix side condition is needed for scalars at least two below
    the certified base order: each MSB prefix is at most the final scalar. -/
theorem hostLadderX_in_range (scalar width : Nat)
    (bounded : scalar < 2 ^ width)
    (belowWrap : scalar + 1 < challenge60Order) :
    hostLadderX (534 : F) 4 scalar width =
      (groupX (534 : F)
        (scalar • publishedMontgomeryBase)).getD 0 := by
  apply hostLadderX_matches_group scalar width bounded
  intro n member
  have leFinal := scanl_prefix_le_fold (msbBits scalar width) 0 n member
  rw [decode_msbBits_of_lt scalar width bounded] at leFinal
  dsimp [SafePrefix]
  omega

/-- Complete base-subgroup correctness, including the final scalar
    `baseOrder - 1`: no condition is imposed on the terminal successor. -/
theorem hostLadderX_below_order (scalar width : Nat)
    (bounded : scalar < 2 ^ width)
    (within : scalar < challenge60Order) :
    hostLadderX (534 : F) 4 scalar width =
      (groupX (534 : F)
        (scalar • publishedMontgomeryBase)).getD 0 := by
  have runWithin :
      (msbBits scalar width).foldl extendPrefix 0 < challenge60Order := by
    rw [decode_msbBits_of_lt scalar width bounded]
    exact within
  have safe := safeRun_of_final_within (msbBits scalar width) 0 runWithin
  have run := represents_run (msbBits scalar width) 0
    ((1, 0), (4, 1)) initial_represents safe
  rw [decode_msbBits_of_lt scalar width bounded] at run
  have coordinate := represents_left scalar _ run
  have cardLarge : 2 < Fintype.card F := by
    rw [Cryptopals.StepanovPremises.field_card]
    decide
  rw [hostLadderX, hostProjectiveX_correct cardLarge]
  exact congrArg (fun x : Option F => x.getD 0) coordinate

/-- A valid x/z representation never uses the ambiguous projective pair
    `(0,0)` for the group identity. -/
def RepresentsPoint (point : MPoint) (coords : F × F) : Prop :=
  match point with
  | .zero => coords.2 = 0 ∧ coords.1 ≠ 0
  | .some x _ _ => coords.2 ≠ 0 ∧ coords.1 / coords.2 = x

def RepresentsGlobal (index : Nat) (state : ProjectiveState) : Prop :=
  RepresentsPoint (index • publishedMontgomeryBase) state.1 ∧
    RepresentsPoint ((index + 1) • publishedMontgomeryBase) state.2

theorem representsPoint_iff (point : MPoint) (coords : F × F) :
    RepresentsPoint point coords ↔
      projectiveX coords = groupX (534 : F) point ∧
        (coords.1 ≠ 0 ∨ coords.2 ≠ 0) := by
  cases point with
  | zero =>
      simp only [RepresentsPoint, groupX, projectiveX]
      by_cases denominator : coords.2 = 0
      · simp [denominator]
      · simp [denominator]
  | some x y proof =>
      simp only [RepresentsPoint, groupX]
      by_cases denominator : coords.2 = 0
      · simp [projectiveX, denominator]
      · simp [projectiveX, denominator]

theorem projective_nondegenerate_of_nonzero_group
    (point : MPoint) (coords : F × F)
    (nonzero : point ≠ 0)
    (correctX : projectiveX coords = groupX (534 : F) point) :
    coords.1 ≠ 0 ∨ coords.2 ≠ 0 := by
  cases point with
  | zero => exact False.elim (nonzero rfl)
  | some x y proof =>
      right
      exact (projectiveX_eq_some coords x
        (by simpa [groupX] using correctX)).1

theorem published_base_nonzero : publishedMontgomeryBase ≠ 0 := by
  intro zero
  have coordinate := publishedMontgomeryBase_groupX
  rw [zero] at coordinate
  simp [groupX] at coordinate

/-- The published odd-prime-order subgroup has no nonidentity point of order
    two, including after arbitrarily many scalar wraparounds. -/
theorem scalar_double_nonzero_global (n : Nat)
    (nonzero : n • publishedMontgomeryBase ≠ 0) :
    n • publishedMontgomeryBase + n • publishedMontgomeryBase ≠ 0 := by
  have residueNonzero : n % challenge60Order ≠ 0 := by
    intro zero
    exact nonzero (scalar_residue_zero n zero)
  have positive : 0 < n % challenge60Order := Nat.pos_of_ne_zero residueNonzero
  have within : n % challenge60Order < challenge60Order :=
    Nat.mod_lt n (by decide)
  have doubled := scalar_double_nonzero (n % challenge60Order) positive within
  have doubled' :
      (n % challenge60Order) • publishedMontgomeryBase +
        (n % challenge60Order) • publishedMontgomeryBase ≠ 0 := by
    simpa [two_mul, add_nsmul] using doubled
  rw [scalar_mod_order n] at doubled'
  exact doubled'

theorem global_double_nondegenerate (index : Nat) (coords : F × F)
    (valid : RepresentsPoint (index • publishedMontgomeryBase) coords) :
    (doubleXZ (534 : F) coords).1 ≠ 0 ∨
      (doubleXZ (534 : F) coords).2 ≠ 0 := by
  cases point : index • publishedMontgomeryBase with
  | zero =>
      have infinity : coords.2 = 0 ∧ coords.1 ≠ 0 := by
        simpa [RepresentsPoint, point] using valid
      have shape : coords = (coords.1, 0) := Prod.ext rfl infinity.1
      rw [shape]
      exact Or.inl (doubleXZ_infinite_preserved (534 : F)
        coords.1 infinity.2).2
  | some x y proof =>
      have represented : coords.2 ≠ 0 ∧ coords.1 / coords.2 = x := by
        simpa [RepresentsPoint, point] using valid
      have pointNonzero : index • publishedMontgomeryBase ≠ 0 := by
        rw [point]
        simp
      have doubledNonzero := scalar_double_nonzero_global index pointNonzero
      have yNonzero : y ≠ 0 := by
        intro zeroY
        subst y
        have vertical :
            (WeierstrassCurve.Affine.Point.some x 0 proof : MPoint) +
              WeierstrassCurve.Affine.Point.some x 0 proof = 0 := by
          exact WeierstrassCurve.Affine.Point.add_self_of_Y_eq
            (by simp [Cryptopals.MontgomeryLadder.curve,
              WeierstrassCurve.Affine.negY])
        apply doubledNonzero
        rw [point]
        exact vertical
      have coordinate := doubleXZ_projectiveX_eq_groupX_nonvertical
        (534 : F) coords.1 coords.2 x y represented.1 represented.2
        proof (by decide) yNonzero
      rw [← point] at coordinate
      exact projective_nondegenerate_of_nonzero_group _ _
        doubledNonzero coordinate

theorem initial_global :
    RepresentsGlobal 0 ((1, 0), (4, 1)) := by
  have base := publishedMontgomeryBase_groupX
  cases point : publishedMontgomeryBase with
  | zero =>
      rw [point] at base
      simp [groupX] at base
  | some x y proof =>
      rw [point] at base
      have xEqual : x = 4 := Option.some.inj (by simpa [groupX] using base)
      subst x
      simp [RepresentsGlobal, RepresentsPoint, point]

/-- Every possible adjacent subgroup state refines one host step, regardless
    of how many times the scalar has passed the exact base order. -/
theorem global_step_x (index : Nat) (state : ProjectiveState) (bit : Bool)
    (valid : RepresentsGlobal index state) :
    let coordinates := ladderStepHost (534 : F) 4 bit state
    let points := abstractStep bit
      (index • publishedMontgomeryBase,
        (index + 1) • publishedMontgomeryBase)
    projectiveX coordinates.1 = groupX (534 : F) points.1 ∧
      projectiveX coordinates.2 = groupX (534 : F) points.2 := by
  by_cases zeroResidue : index % challenge60Order = 0
  · have zeroPoint := scalar_residue_zero index zeroResidue
    cases rightPoint : (index + 1) • publishedMontgomeryBase with
    | zero =>
        have rightBase : (index + 1) • publishedMontgomeryBase =
            publishedMontgomeryBase := by
          rw [add_nsmul, zeroPoint]
          simp
        have impossible := publishedMontgomeryBase_groupX
        rw [← rightBase, rightPoint] at impossible
        simp [groupX] at impossible
    | some x y proof =>
        have leftValid : state.1.2 = 0 ∧ state.1.1 ≠ 0 := by
          simpa [RepresentsGlobal, RepresentsPoint, zeroPoint] using valid.1
        have rightValid : state.2.2 ≠ 0 ∧ state.2.1 / state.2.2 = x := by
          simpa [RepresentsGlobal, RepresentsPoint, rightPoint] using valid.2
        have stateShape : state =
            ((state.1.1, 0), (state.2.1, state.2.2)) := by
          ext <;> simp [leftValid.1]
        rw [stateShape]
        simpa only [rightPoint] using
          (subgroup_zero_step index bit zeroResidue
            state.1.1 state.2.1 state.2.2 x y proof rightPoint
            leftValid.2 rightValid.1 rightValid.2)
  · by_cases lastResidue :
        index % challenge60Order = challenge60Order - 1
    · obtain ⟨negative, rightZero⟩ := scalar_residue_last index lastResidue
      cases leftPoint : index • publishedMontgomeryBase with
      | zero =>
          have impossible := publishedMontgomeryBase_groupX
          rw [← groupX_neg (534 : F) publishedMontgomeryBase,
            ← negative, leftPoint] at impossible
          simp [groupX] at impossible
      | some x y proof =>
          have leftValid : state.1.2 ≠ 0 ∧
              state.1.1 / state.1.2 = x := by
            simpa [RepresentsGlobal, RepresentsPoint, leftPoint] using valid.1
          have rightValid : state.2.2 = 0 ∧ state.2.1 ≠ 0 := by
            simpa [RepresentsGlobal, RepresentsPoint, rightZero] using valid.2
          have stateShape : state =
              ((state.1.1, state.1.2), (state.2.1, 0)) := by
            ext <;> simp [rightValid.1]
          rw [stateShape]
          simpa only [leftPoint] using
            (subgroup_wrap_step index bit lastResidue
              state.1.1 state.1.2 state.2.1 x y proof leftPoint
              leftValid.1 leftValid.2 rightValid.2)
    · have residueBound : index % challenge60Order < challenge60Order :=
        Nat.mod_lt index (by decide)
      have positive : 0 < index % challenge60Order := by omega
      have nextWithin : index % challenge60Order + 1 < challenge60Order := by
        omega
      have leftNonzero : index • publishedMontgomeryBase ≠ 0 := by
        rw [← scalar_mod_order index]
        exact scalar_nonzero _ positive residueBound
      have rightNonzero : (index + 1) • publishedMontgomeryBase ≠ 0 := by
        have same : (index % challenge60Order + 1) •
            publishedMontgomeryBase = (index + 1) •
              publishedMontgomeryBase := by
          simp only [add_nsmul, one_nsmul, scalar_mod_order]
        rw [← same]
        exact scalar_nonzero _ (by omega) nextWithin
      cases leftPoint : index • publishedMontgomeryBase with
      | zero => exact False.elim (leftNonzero leftPoint)
      | some x₁ y₁ leftProof =>
        cases rightPoint : (index + 1) • publishedMontgomeryBase with
        | zero => exact False.elim (rightNonzero rightPoint)
        | some x₂ y₂ rightProof =>
          have leftValid : state.1.2 ≠ 0 ∧
              state.1.1 / state.1.2 = x₁ := by
            simpa [RepresentsGlobal, RepresentsPoint, leftPoint] using valid.1
          have rightValid : state.2.2 ≠ 0 ∧
              state.2.1 / state.2.2 = x₂ := by
            simpa [RepresentsGlobal, RepresentsPoint, rightPoint] using valid.2
          simpa only [leftPoint, rightPoint, Prod.mk.eta] using
            (subgroup_interior_step index bit positive nextWithin
              state.1.1 state.1.2 state.2.1 state.2.2
              x₁ y₁ x₂ y₂ leftProof rightProof leftPoint rightPoint
              leftValid.1 rightValid.1 leftValid.2 rightValid.2)

theorem global_differential_nondegenerate
    (index : Nat) (state : ProjectiveState)
    (valid : RepresentsGlobal index state) :
    (differentialAddXZ 4 state.1 state.2).1 ≠ 0 ∨
      (differentialAddXZ 4 state.1 state.2).2 ≠ 0 := by
  by_cases leftZero : index • publishedMontgomeryBase = 0
  · have rightBase : (index + 1) • publishedMontgomeryBase =
        publishedMontgomeryBase := by
      rw [add_nsmul, leftZero]
      simp
    obtain ⟨y, baseProof, basePoint⟩ := base_exists
    have leftValid : state.1.2 = 0 ∧ state.1.1 ≠ 0 := by
      simpa [RepresentsGlobal, RepresentsPoint, leftZero] using valid.1
    have rightValid : state.2.2 ≠ 0 ∧ state.2.1 / state.2.2 = 4 := by
      have represented := valid.2
      change RepresentsPoint ((index + 1) • publishedMontgomeryBase)
        state.2 at represented
      rw [rightBase, basePoint] at represented
      exact represented
    right
    have output := differentialAddXZ_infinite_left 4
      state.1.1 state.2.1 state.2.2 (by decide) leftValid.2
      rightValid.1 rightValid.2
    have finite := (projectiveX_eq_some _ 4 output).1
    have shape : (state.1.1, 0) = state.1 :=
      Prod.ext rfl leftValid.1.symm
    rw [shape] at finite
    exact finite
  · by_cases rightZero : (index + 1) • publishedMontgomeryBase = 0
    · have negative : index • publishedMontgomeryBase =
          -publishedMontgomeryBase := by
        have sum : index • publishedMontgomeryBase +
            publishedMontgomeryBase = 0 := by
          simpa [add_nsmul] using rightZero
        exact eq_neg_iff_add_eq_zero.mpr sum
      have leftValid : state.1.2 ≠ 0 ∧ state.1.1 / state.1.2 = 4 := by
        have coordinate : groupX (534 : F)
            (index • publishedMontgomeryBase) = some 4 := by
          rw [negative, groupX_neg]
          exact publishedMontgomeryBase_groupX
        cases point : index • publishedMontgomeryBase with
        | zero => exact False.elim (leftZero point)
        | some x y proof =>
          have xEqual : x = 4 := by
            rw [point] at coordinate
            exact Option.some.inj (by simpa [groupX] using coordinate)
          have represented : state.1.2 ≠ 0 ∧
              state.1.1 / state.1.2 = x := by
            simpa [RepresentsGlobal, RepresentsPoint, point] using valid.1
          exact ⟨represented.1, by rw [represented.2, xEqual]⟩
      have rightValid : state.2.2 = 0 ∧ state.2.1 ≠ 0 := by
        simpa [RepresentsGlobal, RepresentsPoint, rightZero] using valid.2
      right
      have output := differentialAddXZ_infinite_right 4
        state.1.1 state.1.2 state.2.1 (by decide)
        leftValid.1 rightValid.2 leftValid.2
      have finite := (projectiveX_eq_some _ 4 output).1
      have shape : (state.2.1, 0) = state.2 :=
        Prod.ext rfl rightValid.1.symm
      rw [shape] at finite
      exact finite
    · have residueBound : index % challenge60Order < challenge60Order :=
        Nat.mod_lt index (by decide)
      have positive : 0 < index % challenge60Order := by
        by_contra notPositive
        have zeroResidue : index % challenge60Order = 0 := by omega
        exact leftZero (scalar_residue_zero index zeroResidue)
      have nextWithin : index % challenge60Order + 1 < challenge60Order := by
        by_contra notWithin
        have lastResidue : index % challenge60Order = challenge60Order - 1 := by
          omega
        exact rightZero (scalar_residue_last index lastResidue).2
      cases leftPoint : index • publishedMontgomeryBase with
      | zero => exact False.elim (leftZero leftPoint)
      | some x₁ y₁ leftProof =>
        cases rightPoint : (index + 1) • publishedMontgomeryBase with
        | zero => exact False.elim (rightZero rightPoint)
        | some x₂ y₂ rightProof =>
          have leftValid : state.1.2 ≠ 0 ∧
              state.1.1 / state.1.2 = x₁ := by
            simpa [RepresentsGlobal, RepresentsPoint, leftPoint] using valid.1
          have rightValid : state.2.2 ≠ 0 ∧
              state.2.1 / state.2.2 = x₂ := by
            simpa [RepresentsGlobal, RepresentsPoint, rightPoint] using valid.2
          have leftSame := scalar_mod_order index
          have rightSame : (index % challenge60Order + 1) •
              publishedMontgomeryBase = (index + 1) •
                publishedMontgomeryBase := by
            simp only [add_nsmul, one_nsmul, leftSame]
          exact adjacent_differential_nondegenerate
            (index % challenge60Order) positive nextWithin
            state.1.1 state.1.2 state.2.1 state.2.2
            x₁ y₁ x₂ y₂ leftProof rightProof
            (leftSame.trans leftPoint) (rightSame.trans rightPoint)
            leftValid.1 rightValid.1 leftValid.2 rightValid.2

/-- The only remaining condition for a complete global inductive invariant is
    arithmetic nondegeneracy of the two resulting projective pairs. -/
theorem global_step_represents_of_nondegenerate
    (index : Nat) (state : ProjectiveState) (bit : Bool)
    (valid : RepresentsGlobal index state)
    (leftNonzero :
      (ladderStepHost (534 : F) 4 bit state).1.1 ≠ 0 ∨
        (ladderStepHost (534 : F) 4 bit state).1.2 ≠ 0)
    (rightNonzero :
      (ladderStepHost (534 : F) 4 bit state).2.1 ≠ 0 ∨
        (ladderStepHost (534 : F) 4 bit state).2.2 ≠ 0) :
    RepresentsGlobal (extendPrefix index bit)
      (ladderStepHost (534 : F) 4 bit state) := by
  have step := global_step_x index state bit valid
  have tracked := abstractStep_tracks_prefix
    publishedMontgomeryBase index bit
  dsimp only at step
  rw [tracked] at step
  unfold RepresentsGlobal
  constructor
  · exact (representsPoint_iff _ _).mpr ⟨step.1, leftNonzero⟩
  · exact (representsPoint_iff _ _).mpr ⟨step.2, rightNonzero⟩

theorem global_step_nondegenerate
    (index : Nat) (state : ProjectiveState) (bit : Bool)
    (valid : RepresentsGlobal index state) :
    ((ladderStepHost (534 : F) 4 bit state).1.1 ≠ 0 ∨
      (ladderStepHost (534 : F) 4 bit state).1.2 ≠ 0) ∧
    ((ladderStepHost (534 : F) 4 bit state).2.1 ≠ 0 ∨
      (ladderStepHost (534 : F) 4 bit state).2.2 ≠ 0) := by
  rcases state with ⟨leftCoords, rightCoords⟩
  have leftDouble := global_double_nondegenerate index leftCoords valid.1
  have rightDouble := global_double_nondegenerate (index + 1) rightCoords valid.2
  have added := global_differential_nondegenerate index
    (leftCoords, rightCoords) valid
  cases bit with
  | false =>
      simpa only [ladderStepHost_branches, Bool.false_eq_true, ite_false]
        using And.intro leftDouble added
  | true =>
      have swapped : differentialAddXZ (4 : F) rightCoords leftCoords =
          differentialAddXZ 4 leftCoords rightCoords :=
        differentialAddXZ_comm 4 rightCoords leftCoords
      simpa only [ladderStepHost_branches, ite_true, swapped]
        using And.intro added rightDouble

theorem global_step_represents
    (index : Nat) (state : ProjectiveState) (bit : Bool)
    (valid : RepresentsGlobal index state) :
    RepresentsGlobal (extendPrefix index bit)
      (ladderStepHost (534 : F) 4 bit state) := by
  obtain ⟨left, right⟩ := global_step_nondegenerate index state bit valid
  exact global_step_represents_of_nondegenerate
    index state bit valid left right

/-- The executable projective host loop represents the actual affine group
    pair after every bit, with no scalar-order or midpoint restriction. -/
theorem global_fold (bits : List Bool) :
    ∀ (index : Nat) (state : ProjectiveState),
      RepresentsGlobal index state →
      RepresentsGlobal (bits.foldl extendPrefix index)
        (bits.foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
          state) := by
  induction bits with
  | nil =>
      intro index state valid
      simpa using valid
  | cons bit rest ih =>
      intro index state valid
      simpa only [List.foldl_cons] using
        ih (extendPrefix index bit)
          (ladderStepHost (534 : F) 4 bit state)
          (global_step_represents index state bit valid)

/-- Full fixed-width correctness of the concrete base-point ladder, even
    after repeated subgroup wraparound and at the maximum accepted scalar. -/
theorem hostLadderX_all_bounded (scalar width : Nat)
    (bounded : scalar < 2 ^ width) :
    hostLadderX (534 : F) 4 scalar width =
      (groupX (534 : F)
        (scalar • publishedMontgomeryBase)).getD 0 := by
  have run := global_fold (msbBits scalar width) 0
    ((1, 0), (4, 1)) initial_global
  rw [decode_msbBits_of_lt scalar width bounded] at run
  have coordinate := (representsPoint_iff _ _).mp run.1
  have cardLarge : 2 < Fintype.card F := by
    rw [Cryptopals.StepanovPremises.field_card]
    decide
  rw [hostLadderX, hostProjectiveX_correct cardLarge]
  exact congrArg (fun x : Option F => x.getD 0) coordinate.1

theorem published_ladder_matches_group_from_invariant :
    hostLadderX (534 : F) 4
        21483256643308447154063720556140949517 128 =
      (groupX (534 : F)
        (21483256643308447154063720556140949517 •
          publishedMontgomeryBase)).getD 0 := by
  exact hostLadderX_all_bounded _ 128 (by decide)

end Cryptopals.ConcreteChallenge60ScalarGeometry
