import PaddingFloorWindowCount47
import Mathlib.Algebra.BigOperators.Intervals
import Mathlib.Algebra.BigOperators.Ring.Finset

set_option autoImplicit false

namespace Cryptopals.PaddingFloorSumEuclid47

open scoped BigOperators

def floorSum (count modulus slope offset : Nat) : Nat :=
  ∑ index ∈ Finset.range count, (slope * index + offset) / modulus

/-- Strip the quotient parts of the slope and offset before Euclidean
reciprocity. This identity holds pointwise, so it does not hide an
independence or sampling premise. -/
theorem div_normalize (index modulus slope offset : Nat)
    (positive : 0 < modulus) :
    (slope * index + offset) / modulus =
      (slope / modulus) * index + offset / modulus +
        ((slope % modulus) * index + offset % modulus) / modulus := by
  have decomposition : slope * index + offset =
      ((slope % modulus) * index + offset % modulus) +
        modulus * ((slope / modulus) * index + offset / modulus) := by
    calc
      slope * index + offset =
          (slope % modulus + modulus * (slope / modulus)) * index +
            (offset % modulus + modulus * (offset / modulus)) := by
              simp only [Nat.mod_add_div]
      _ = ((slope % modulus) * index + offset % modulus) +
            modulus * ((slope / modulus) * index + offset / modulus) := by
              simp only [Nat.add_mul, Nat.mul_add, Nat.mul_assoc]
              omega
  rw [decomposition, Nat.add_mul_div_left _ _ positive]
  omega

/-- The finite floor sum splits into an elementary quotient contribution
and a normalized remainder with both coefficients below the modulus. -/
theorem floor_sum_normalize (count modulus slope offset : Nat)
    (positive : 0 < modulus) :
    floorSum count modulus slope offset =
      ∑ index ∈ Finset.range count,
        ((slope / modulus) * index + offset / modulus) +
          floorSum count modulus (slope % modulus) (offset % modulus) := by
  simp only [floorSum]
  conv_lhs =>
    arg 2
    ext index
    rw [div_normalize index modulus slope offset positive]
  rw [Finset.sum_add_distrib]

/-- The quotient contribution is a closed triangular sum, so normalization
does not iterate over candidate positions. -/
theorem floor_sum_normalize_closed (count modulus slope offset : Nat)
    (positive : 0 < modulus) :
    floorSum count modulus slope offset =
      (slope / modulus) * (count * (count - 1) / 2) +
        (offset / modulus) * count +
          floorSum count modulus (slope % modulus) (offset % modulus) := by
  rw [floor_sum_normalize count modulus slope offset positive]
  rw [Finset.sum_add_distrib]
  rw [← Finset.mul_sum (Finset.range count) (fun index : Nat => index)
    (slope / modulus)]
  simp [Finset.sum_range_id, Finset.sum_const, Finset.card_range,
    Nat.mul_comm]

/-- If even the endpoint numerator is below the modulus, the whole floor sum
vanishes. This is the nonrecursive stopping case. -/
theorem floor_sum_zero (count modulus slope offset : Nat)
    (_positive : 0 < modulus)
    (below : slope * count + offset < modulus) :
    floorSum count modulus slope offset = 0 := by
  unfold floorSum
  apply Finset.sum_eq_zero
  intro index member
  have indexBound : index ≤ count := Nat.le_of_lt (Finset.mem_range.mp member)
  have scaled := Nat.mul_le_mul_left slope indexBound
  have numeratorBelow : slope * index + offset < modulus := by omega
  exact Nat.div_eq_of_lt numeratorBelow

/-- Reflecting both indices across the two sides of the lattice rectangle
turns a quotient threshold into the reciprocal threshold. -/
theorem reciprocal_threshold (count modulus slope offset index rank : Nat)
    (_positive : 0 < modulus) (indexBound : index < count)
    (rankBound : rank < (slope * count + offset) / modulus) :
    (((slope * count + offset) / modulus - rank) * modulus ≤
      slope * index + offset) ↔
      slope * (count - index) ≤
        modulus * rank + (slope * count + offset) % modulus := by
  let quotient := (slope * count + offset) / modulus
  let residue := (slope * count + offset) % modulus
  have indexParts :
      slope * (count - index) + slope * index = slope * count := by
    have sum : count - index + index = count := by omega
    calc
      slope * (count - index) + slope * index =
          slope * ((count - index) + index) := by
            simp only [Nat.mul_add]
      _ = slope * count := by rw [sum]
  have rankParts :
      (quotient - rank) * modulus + modulus * rank =
        modulus * quotient := by
    have sum : quotient - rank + rank = quotient := by
      dsimp only [quotient]
      omega
    calc
      (quotient - rank) * modulus + modulus * rank =
          modulus * ((quotient - rank) + rank) := by
            simp only [Nat.mul_add, Nat.mul_comm (quotient - rank) modulus]
      _ = modulus * quotient := by rw [sum]
  have divisionParts :
      residue + modulus * quotient = slope * count + offset := by
    exact Nat.mod_add_div (slope * count + offset) modulus
  dsimp only [quotient, residue] at rankParts divisionParts ⊢
  omega

/-- A finite prefix has exactly `min limit bound` positions below `bound`. -/
theorem sum_lt_indicator (limit bound : Nat) :
    (∑ index ∈ Finset.range limit, if index < bound then 1 else 0) =
      min limit bound := by
  induction limit with
  | zero => simp
  | succ limit hypothesis =>
      rw [Finset.sum_range_succ, hypothesis]
      by_cases within : limit < bound
      · simp [within]
        omega
      · simp [within]
        omega

/-- Count quotient thresholds in a finite prefix without enumerating their
individual witnesses. -/
theorem threshold_count (limit value modulus : Nat)
    (positive : 0 < modulus) (enough : value / modulus ≤ limit) :
    (∑ rank ∈ Finset.range limit,
      if (rank + 1) * modulus ≤ value then 1 else 0) =
        value / modulus := by
  have criterion (rank : Nat) :
      (rank + 1) * modulus ≤ value ↔ rank < value / modulus := by
    have iff := (Nat.le_div_iff_mul_le positive
      (x := rank + 1) (y := value))
    omega
  calc
    (∑ rank ∈ Finset.range limit,
        if (rank + 1) * modulus ≤ value then 1 else 0) =
        ∑ rank ∈ Finset.range limit,
          if rank < value / modulus then 1 else 0 := by
            apply Finset.sum_congr rfl
            intro rank _
            simp only [criterion rank]
    _ = min limit (value / modulus) := sum_lt_indicator limit (value / modulus)
    _ = value / modulus := Nat.min_eq_right enough

theorem source_quotient_le (count modulus slope offset index : Nat)
    (indexBound : index < count) :
    (slope * index + offset) / modulus ≤
      (slope * count + offset) / modulus := by
  have scaled := Nat.mul_le_mul_left slope (Nat.le_of_lt indexBound)
  exact Nat.div_le_div_right (Nat.add_le_add_right scaled offset)

theorem reciprocal_value_le (count modulus slope offset rank : Nat)
    (_positiveSlope : 0 < slope) (offsetBelow : offset < modulus)
    (rankBound : rank < (slope * count + offset) / modulus) :
    (modulus * rank + (slope * count + offset) % modulus) / slope ≤ count := by
  have scaled := Nat.mul_le_mul_left modulus (Nat.succ_le_of_lt rankBound)
  have scaled' : modulus * rank + modulus ≤
      modulus * ((slope * count + offset) / modulus) := by
    simpa only [Nat.succ_eq_add_one, Nat.mul_add, Nat.mul_one] using scaled
  have divided := Nat.mod_add_div (slope * count + offset) modulus
  have below :
      modulus * rank + (slope * count + offset) % modulus <
        slope * count := by omega
  exact Nat.div_le_of_le_mul (Nat.le_of_lt below)

/-- Reflect the source index in one fixed quotient row. -/
theorem reflected_inner_sum (count modulus slope offset rank : Nat)
    (positiveModulus : 0 < modulus)
    (rankBound : rank < (slope * count + offset) / modulus) :
    (∑ index ∈ Finset.range count,
      if (((slope * count + offset) / modulus - 1 - rank) + 1) * modulus ≤
          slope * index + offset then 1 else 0) =
      ∑ index ∈ Finset.range count,
        if slope * (index + 1) ≤
            modulus * rank + (slope * count + offset) % modulus then 1 else 0 := by
  let quotient := (slope * count + offset) / modulus
  rw [← Finset.sum_range_reflect
    (fun index => if (quotient - 1 - rank + 1) * modulus ≤
      slope * index + offset then (1 : Nat) else 0) count]
  apply Finset.sum_congr rfl
  intro index member
  have indexBound : index < count := Finset.mem_range.mp member
  have reflectedBound : count - 1 - index < count := by omega
  have rankEq : quotient - 1 - rank + 1 = quotient - rank := by
    dsimp only [quotient]
    omega
  have indexEq : count - (count - 1 - index) = index + 1 := by omega
  have criterion := reciprocal_threshold count modulus slope offset
    (count - 1 - index) rank positiveModulus reflectedBound rankBound
  have criterion' :
      (quotient - 1 - rank + 1) * modulus ≤
          slope * (count - 1 - index) + offset ↔
        slope * (index + 1) ≤
          modulus * rank + (slope * count + offset) % modulus := by
    rw [rankEq, ← indexEq]
    exact criterion
  simp only [criterion']

/-- Euclidean reciprocity for a normalized offset. After stripping quotient
parts, the next modulus is the old slope. -/
theorem floor_sum_reciprocal (count modulus slope offset : Nat)
    (positiveModulus : 0 < modulus) (positiveSlope : 0 < slope)
    (offsetBelow : offset < modulus) :
    floorSum count modulus slope offset =
      floorSum ((slope * count + offset) / modulus) slope modulus
        ((slope * count + offset) % modulus) := by
  let quotient := (slope * count + offset) / modulus
  let residue := (slope * count + offset) % modulus
  change floorSum count modulus slope offset =
    floorSum quotient slope modulus residue
  have forward : floorSum count modulus slope offset =
      ∑ index ∈ Finset.range count,
        ∑ rank ∈ Finset.range quotient,
          if (rank + 1) * modulus ≤ slope * index + offset then
            (1 : Nat) else 0 := by
    unfold floorSum
    apply Finset.sum_congr rfl
    intro index member
    exact (threshold_count quotient (slope * index + offset) modulus
      positiveModulus (source_quotient_le count modulus slope offset index
        (Finset.mem_range.mp member))).symm
  calc
    floorSum count modulus slope offset =
        ∑ index ∈ Finset.range count,
          ∑ rank ∈ Finset.range quotient,
            if (rank + 1) * modulus ≤ slope * index + offset then
              (1 : Nat) else 0 := forward
    _ = ∑ rank ∈ Finset.range quotient,
          ∑ index ∈ Finset.range count,
            if (rank + 1) * modulus ≤ slope * index + offset then
              (1 : Nat) else 0 := Finset.sum_comm
    _ = ∑ rank ∈ Finset.range quotient,
          ∑ index ∈ Finset.range count,
            if (quotient - 1 - rank + 1) * modulus ≤
                slope * index + offset then (1 : Nat) else 0 := by
              rw [← Finset.sum_range_reflect
                (fun rank => ∑ index ∈ Finset.range count,
                  if (rank + 1) * modulus ≤ slope * index + offset then
                    (1 : Nat) else 0) quotient]
    _ = ∑ rank ∈ Finset.range quotient,
          ∑ index ∈ Finset.range count,
            if slope * (index + 1) ≤ modulus * rank + residue then
              (1 : Nat) else 0 := by
              apply Finset.sum_congr rfl
              intro rank member
              exact reflected_inner_sum count modulus slope offset rank
                positiveModulus (Finset.mem_range.mp member)
    _ = floorSum quotient slope modulus residue := by
          unfold floorSum
          apply Finset.sum_congr rfl
          intro rank member
          simpa only [Nat.mul_comm slope] using
            (threshold_count count (modulus * rank + residue) slope
              positiveSlope (reciprocal_value_le count modulus slope offset rank
                positiveSlope offsetBelow (Finset.mem_range.mp member)))

/-- A direct Euclidean evaluator. Each recursive call replaces the modulus
with the old slope remainder, so it never scans the candidate prefix. -/
def fastFloorSum (count modulus slope offset : Nat) : Nat :=
  if _zeroModulus : modulus = 0 then 0 else
    let reducedSlope := slope % modulus
    let reducedOffset := offset % modulus
    let base :=
      (slope / modulus) * (count * (count - 1) / 2) +
        (offset / modulus) * count
    base + if reducedSlope = 0 then 0 else
      fastFloorSum ((reducedSlope * count + reducedOffset) / modulus)
        reducedSlope modulus ((reducedSlope * count + reducedOffset) % modulus)
termination_by modulus
decreasing_by
  exact Nat.mod_lt slope (Nat.pos_of_ne_zero _zeroModulus)

/-- The Euclidean evaluator equals the finite floor sum for every positive
modulus, including zero count and zero slope. -/
theorem fastFloorSum_correct :
    ∀ modulus count slope offset : Nat, 0 < modulus →
      fastFloorSum count modulus slope offset =
        floorSum count modulus slope offset := by
  intro modulus
  induction modulus using Nat.strong_induction_on with
  | h modulus inductionHypothesis =>
      intro count slope offset positive
      have nonzero : modulus ≠ 0 := by omega
      let reducedSlope := slope % modulus
      let reducedOffset := offset % modulus
      let base :=
        (slope / modulus) * (count * (count - 1) / 2) +
          (offset / modulus) * count
      have normalized :
          floorSum count modulus slope offset =
            base + floorSum count modulus reducedSlope reducedOffset := by
        exact floor_sum_normalize_closed count modulus slope offset positive
      rw [fastFloorSum]
      simp only [nonzero, ↓reduceDIte]
      change base + (if reducedSlope = 0 then 0 else
        fastFloorSum ((reducedSlope * count + reducedOffset) / modulus)
          reducedSlope modulus
          ((reducedSlope * count + reducedOffset) % modulus)) =
            floorSum count modulus slope offset
      rw [normalized]
      by_cases zeroSlope : reducedSlope = 0
      · have below : reducedSlope * count + reducedOffset < modulus := by
          dsimp only [reducedSlope, reducedOffset] at zeroSlope ⊢
          simp only [zeroSlope, Nat.zero_mul, Nat.zero_add]
          exact Nat.mod_lt offset positive
        have remainderZero := floor_sum_zero count modulus reducedSlope
          reducedOffset positive below
        rw [zeroSlope] at remainderZero
        simp only [zeroSlope, ↓reduceIte, Nat.add_zero]
        simp only [remainderZero, Nat.add_zero]
      · have slopePositive : 0 < reducedSlope := Nat.pos_of_ne_zero zeroSlope
        have slopeBelow : reducedSlope < modulus := Nat.mod_lt slope positive
        have offsetBelow : reducedOffset < modulus := Nat.mod_lt offset positive
        have swapped := floor_sum_reciprocal count modulus reducedSlope
          reducedOffset positive slopePositive offsetBelow
        have recursive := inductionHypothesis reducedSlope slopeBelow
          ((reducedSlope * count + reducedOffset) / modulus)
          modulus ((reducedSlope * count + reducedOffset) % modulus)
          slopePositive
        simp only [zeroSlope, ↓reduceIte]
        rw [swapped, recursive]

end Cryptopals.PaddingFloorSumEuclid47
