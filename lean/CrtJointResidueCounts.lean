import BoundedCongruenceCounts
import Mathlib.Data.Finset.Prod
import Mathlib.Data.Rat.Cast.Order

/-! Exact joint counts for two residue projections on a complete common period. -/

namespace Cryptopals.CrtJointResidueCounts

def Compatible (left right : Nat) (pair : Fin left × Fin right) : Prop :=
  pair.1.val ≡ pair.2.val [MOD left.gcd right]

instance (left right : Nat) (pair : Fin left × Fin right) :
    Decidable (Compatible left right pair) :=
  inferInstanceAs (Decidable (pair.1.val ≡ pair.2.val [MOD left.gcd right]))

section PositiveModuli

variable (left right : Nat) (leftPositive : 0 < left) (rightPositive : 0 < right)

def residuePair (index : Fin (left.lcm right)) : Fin left × Fin right :=
  (⟨index.val % left, Nat.mod_lt _ leftPositive⟩, ⟨index.val % right, Nat.mod_lt _ rightPositive⟩)

theorem pair_agrees (index : Fin (left.lcm right)) :
    Compatible left right (residuePair left right leftPositive rightPositive index) := by
  change index.val % left % (left.gcd right) = index.val % right % (left.gcd right)
  rw [Nat.mod_mod_of_dvd _ (Nat.gcd_dvd_left left right),
    Nat.mod_mod_of_dvd _ (Nat.gcd_dvd_right left right)]

noncomputable def pairEquiv :
    Fin (left.lcm right) ≃ {pair : Fin left × Fin right // Compatible left right pair} := by
  let project (index : Fin (left.lcm right)) :
      {pair : Fin left × Fin right // Compatible left right pair} :=
    ⟨residuePair left right leftPositive rightPositive index,
      pair_agrees left right leftPositive rightPositive index⟩
  refine Equiv.ofBijective project ⟨?_, ?_⟩
  · intro first second equal
    have sameLeft : first.val ≡ second.val [MOD left] :=
      congrArg (fun pair : {pair : Fin left × Fin right // Compatible left right pair} =>
        pair.val.1.val) equal
    have sameRight : first.val ≡ second.val [MOD right] :=
      congrArg (fun pair : {pair : Fin left × Fin right // Compatible left right pair} =>
        pair.val.2.val) equal
    have samePeriod := Nat.mod_lcm sameLeft sameRight
    change first.val % (left.lcm right) = second.val % (left.lcm right) at samePeriod
    exact Fin.ext (by simpa only [Nat.mod_eq_of_lt first.isLt, Nat.mod_eq_of_lt second.isLt] using samePeriod)
  · rintro ⟨⟨a, b⟩, compatible⟩
    have agrees : a.val ≡ b.val [MOD left.gcd right] := compatible
    let witness := Nat.chineseRemainder' (n := left) (m := right) agrees
    have bounded : witness.val < left.lcm right :=
      Nat.chineseRemainder'_lt_lcm agrees leftPositive.ne' rightPositive.ne'
    refine ⟨⟨witness.val, bounded⟩, Subtype.ext (Prod.ext (Fin.ext ?_) (Fin.ext ?_))⟩
    · have equal : witness.val % left = a.val % left := witness.property.1
      change witness.val % left = a.val
      exact equal.trans (Nat.mod_eq_of_lt a.isLt)
    · have equal : witness.val % right = b.val % right := witness.property.2
      change witness.val % right = b.val
      exact equal.trans (Nat.mod_eq_of_lt b.isLt)

theorem pair_equiv_apply (index : Fin (left.lcm right)) :
    (pairEquiv left right leftPositive rightPositive index).val =
      residuePair left right leftPositive rightPositive index := rfl

def jointIndices (allowedLeft : Finset (Fin left)) (allowedRight : Finset (Fin right)) :
    Finset (Fin (left.lcm right)) :=
  Finset.univ.filter (fun index =>
    (residuePair left right leftPositive rightPositive index).1 ∈ allowedLeft ∧
    (residuePair left right leftPositive rightPositive index).2 ∈ allowedRight)

end PositiveModuli

def compatiblePairs (left right : Nat) (allowedLeft : Finset (Fin left))
    (allowedRight : Finset (Fin right)) : Finset (Fin left × Fin right) :=
  (allowedLeft ×ˢ allowedRight).filter (Compatible left right)

section Counts

variable (left right : Nat) (leftPositive : 0 < left) (rightPositive : 0 < right)

theorem joint_card (allowedLeft : Finset (Fin left)) (allowedRight : Finset (Fin right)) :
    (jointIndices left right leftPositive rightPositive allowedLeft allowedRight).card =
      (compatiblePairs left right allowedLeft allowedRight).card := by
  let e := pairEquiv left right leftPositive rightPositive
  let restricted : ↥(jointIndices left right leftPositive rightPositive allowedLeft allowedRight) ≃
      ↥(compatiblePairs left right allowedLeft allowedRight) :=
    { toFun := fun index =>
        ⟨(e index.val).val, by
          have allowed : (e index.val).val.1 ∈ allowedLeft ∧ (e index.val).val.2 ∈ allowedRight := by
            simpa only [e, pair_equiv_apply, jointIndices, Finset.mem_filter, Finset.mem_univ, true_and]
              using index.property
          exact Finset.mem_filter.mpr ⟨Finset.mem_product.mpr allowed, (e index.val).property⟩⟩
      invFun := fun pair =>
        let member := Finset.mem_filter.mp pair.property
        let compatible : {pair : Fin left × Fin right // Compatible left right pair} :=
          ⟨pair.val, member.2⟩
        ⟨e.symm compatible, by
          have allowed := Finset.mem_product.mp member.1
          have evaluated : residuePair left right leftPositive rightPositive (e.symm compatible) =
              pair.val := by
            rw [← pair_equiv_apply]
            exact congrArg Subtype.val (e.apply_symm_apply compatible)
          simpa only [jointIndices, Finset.mem_filter, Finset.mem_univ, true_and, evaluated] using allowed⟩
      left_inv := fun index => Subtype.ext (e.symm_apply_apply index.val)
      right_inv := by
        intro pair
        let compatible : {pair : Fin left × Fin right // Compatible left right pair} :=
          ⟨pair.val, (Finset.mem_filter.mp pair.property).2⟩
        apply Subtype.ext
        change (e (e.symm compatible)).val = pair.val
        rw [e.apply_symm_apply] }
  exact (Fintype.card_coe _).symm.trans ((Fintype.card_congr restricted).trans (Fintype.card_coe _))

def bucket {width : Nat} (period : Nat) (values : Finset (Fin width)) (residue : Nat) :
    Finset (Fin width) := values.filter (fun value => value.val % period = residue)

theorem compatible_card_by_gcd (positiveGcd : 0 < left.gcd right)
    (allowedLeft : Finset (Fin left)) (allowedRight : Finset (Fin right)) :
    (compatiblePairs left right allowedLeft allowedRight).card =
      ∑ residue ∈ Finset.range (left.gcd right),
        (bucket (left.gcd right) allowedLeft residue).card *
          (bucket (left.gcd right) allowedRight residue).card := by
  have maps : (↑(compatiblePairs left right allowedLeft allowedRight) : Set (Fin left × Fin right)).MapsTo
      (fun pair => pair.1.val % (left.gcd right)) ↑(Finset.range (left.gcd right)) := by
    intro pair _
    exact Finset.mem_range.mpr (Nat.mod_lt _ positiveGcd)
  rw [Finset.card_eq_sum_card_fiberwise maps]
  apply Finset.sum_congr rfl
  intro residue _
  rw [← Finset.card_product]
  congr 1
  ext pair
  simp only [compatiblePairs, bucket, Compatible, Nat.ModEq, Finset.mem_filter, Finset.mem_product]
  constructor
  · rintro ⟨⟨⟨inLeft, inRight⟩, same⟩, inBucket⟩
    exact ⟨⟨inLeft, inBucket⟩, ⟨inRight, same.symm.trans inBucket⟩⟩
  · rintro ⟨⟨inLeft, leftBucket⟩, ⟨inRight, rightBucket⟩⟩
    exact ⟨⟨⟨inLeft, inRight⟩, leftBucket.trans rightBucket.symm⟩, leftBucket⟩

theorem joint_card_by_gcd (allowedLeft : Finset (Fin left)) (allowedRight : Finset (Fin right)) :
    (jointIndices left right leftPositive rightPositive allowedLeft allowedRight).card =
      ∑ residue ∈ Finset.range (left.gcd right),
        (bucket (left.gcd right) allowedLeft residue).card *
          (bucket (left.gcd right) allowedRight residue).card := by
  rw [joint_card, compatible_card_by_gcd left right (Nat.gcd_pos_of_pos_left right leftPositive)]

theorem joint_singleton_card (a : Fin left) (b : Fin right) :
    (jointIndices left right leftPositive rightPositive {a} {b}).card =
      if Compatible left right (a, b) then 1 else 0 := by
  rw [joint_card, compatiblePairs, Finset.singleton_product_singleton, Finset.filter_singleton]
  split <;> simp

theorem full_fiber_card (period bound residue : Nat) (positive : 0 < period)
    (divides : period ∣ bound) (canonical : residue < period) :
    (BoundedCongruenceCounts.fiber period bound residue).card = bound / period := by
  obtain ⟨blocks, rfl⟩ := divides
  rw [BoundedCongruenceCounts.fiber_card period _ residue positive canonical,
    Nat.mul_div_cancel_left blocks positive]
  cases blocks with
  | zero => simp [BoundedCongruenceCounts.residueCount]
  | succ blocks =>
      rw [Nat.mul_succ]
      have within : residue < period * blocks + period := by omega
      have lower : blocks * period ≤ period * blocks + period - 1 - residue := by
        rw [Nat.mul_comm blocks period]
        omega
      have upper : period * blocks + period - 1 - residue < (blocks + 1) * period := by
        rw [Nat.succ_mul, Nat.mul_comm blocks period]
        omega
      rw [BoundedCongruenceCounts.residueCount, ite_eq_left within, Nat.div_eq_of_lt_le lower upper]

theorem fixed_left_card (a : Fin left) :
    (jointIndices left right leftPositive rightPositive {a} Finset.univ).card = left.lcm right / left := by
  have equal : jointIndices left right leftPositive rightPositive {a} Finset.univ =
      BoundedCongruenceCounts.fiber left (left.lcm right) a.val := by
    ext index
    simp [jointIndices, BoundedCongruenceCounts.fiber, residuePair, Fin.ext_iff]
  rw [equal, full_fiber_card left _ _ leftPositive (Nat.dvd_lcm_left left right) a.isLt]

theorem conditional_singleton_mass (a : Fin left) (b : Fin right) :
    ((jointIndices left right leftPositive rightPositive {a} {b}).card : ℚ) /
      ((jointIndices left right leftPositive rightPositive {a} Finset.univ).card : ℚ) =
        if Compatible left right (a, b) then (left.gcd right : ℚ) / right else 0 := by
  rw [joint_singleton_card, fixed_left_card]
  by_cases agrees : Compatible left right (a, b)
  · rw [ite_eq_left agrees, ite_eq_left agrees]
    have product : (left.lcm right / left) * left.gcd right = right := by
      apply mul_left_cancel₀ leftPositive.ne'
      rw [← Nat.mul_assoc, Nat.mul_div_cancel_left' (Nat.dvd_lcm_left left right), Nat.lcm_mul_gcd]
    have quotientPositive : 0 < left.lcm right / left := by
      by_contra! notPositive
      simp only [Nat.eq_zero_of_le_zero notPositive, Nat.zero_mul] at product
      exact rightPositive.ne' product.symm
    have quotientNonzero : ((left.lcm right / left : Nat) : ℚ) ≠ 0 := by
      exact_mod_cast quotientPositive.ne'
    have rightNonzero : (right : ℚ) ≠ 0 := by exact_mod_cast rightPositive.ne'
    have rationalProduct : ((left.lcm right / left : Nat) : ℚ) * (left.gcd right : ℚ) = right := by
      exact_mod_cast product
    apply (div_eq_div_iff quotientNonzero rightNonzero).2
    simpa [mul_comm (left.gcd right : ℚ)] using rationalProduct.symm
  · simp [agrees]

theorem coprime_joint_card (coprime : left.Coprime right)
    (allowedLeft : Finset (Fin left)) (allowedRight : Finset (Fin right)) :
    (jointIndices left right leftPositive rightPositive allowedLeft allowedRight).card =
      allowedLeft.card * allowedRight.card := by
  rw [joint_card, ← Finset.card_product]
  congr 1
  ext pair
  simp [compatiblePairs, Compatible, coprime.gcd_eq_one, Nat.modEq_one]

theorem joint_card_factors_iff_coprime :
    (∀ allowedLeft : Finset (Fin left), ∀ allowedRight : Finset (Fin right),
      (jointIndices left right leftPositive rightPositive allowedLeft allowedRight).card =
        allowedLeft.card * allowedRight.card) ↔ left.Coprime right := by
  constructor
  · intro factors
    change left.gcd right = 1
    by_contra different
    have gcdPositive := Nat.gcd_pos_of_pos_left right leftPositive
    have aboveOne : 1 < left.gcd right := by omega
    let a : Fin left := ⟨0, leftPositive⟩
    let b : Fin right :=
      ⟨1, aboveOne.trans_le (Nat.le_of_dvd rightPositive (Nat.gcd_dvd_right left right))⟩
    have incompatible : ¬ Compatible left right (a, b) := by
      change ¬ 0 % (left.gcd right) = 1 % (left.gcd right)
      simp [Nat.mod_eq_of_lt aboveOne]
    have contradiction := factors {a} {b}
    rw [joint_singleton_card] at contradiction
    simp [incompatible] at contradiction
  · intro coprime allowedLeft allowedRight
    exact coprime_joint_card left right leftPositive rightPositive coprime allowedLeft allowedRight

end Counts

end Cryptopals.CrtJointResidueCounts
