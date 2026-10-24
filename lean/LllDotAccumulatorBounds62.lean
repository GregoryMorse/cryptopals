import LllScalarWork62
import RationalCommonDenominator
import LllProjectionLoop62

set_option autoImplicit false

/-! Every prefix of the literal left-to-right dot accumulator has a fixed
common denominator. This prevents a growing-denominator premise from being
hidden in the arithmetic work argument. -/
namespace Cryptopals.LllDotAccumulatorBounds62

open LllGramSchmidtUpdates62 LllProjectionLoop62 RationalCommonDenominator
open LllRawPairBounds62 LllScalarWork62
open scoped BigOperators Matrix

def partialDot {n count : Nat} (left right : Vector n) (_bound : count ≤ n) : Rat :=
  dotAccumulator ((List.ofFn left).take count) ((List.ofFn right).take count) 0

theorem take_ofFn {A : Type*} {n count : Nat} (values : Fin n → A) (bound : count ≤ n) :
    List.ofFn (fun i : Fin count => values (i.castLE bound)) = (List.ofFn values).take count := by
  apply List.ext_getElem
  · simp only [List.length_ofFn, List.length_take, Nat.min_eq_left bound]
  · intro index _ _
    simp only [List.getElem_ofFn, List.getElem_take]
    exact congrArg values (Fin.ext rfl)

theorem partial_dot_sum {n count : Nat} (left right : Vector n) (bound : count ≤ n) :
    partialDot left right bound = ∑ i : Fin count, left (i.castLE bound) * right (i.castLE bound) := by
  unfold partialDot
  rw [← take_ofFn left bound, ← take_ofFn right bound, dot_accumulator_ofFn]
  rfl

theorem accumulator_append (leftFirst rightFirst leftRest rightRest : List Rat)
    (length : leftFirst.length = rightFirst.length) (accumulator : Rat) :
    dotAccumulator (leftFirst ++ leftRest) (rightFirst ++ rightRest) accumulator =
      dotAccumulator leftRest rightRest (dotAccumulator leftFirst rightFirst accumulator) := by
  induction leftFirst generalizing rightFirst accumulator with
  | nil =>
    have empty : rightFirst = [] := by simpa only [List.length_nil, eq_comm, List.length_eq_zero_iff] using length
    subst rightFirst
    rfl
  | cons x xs ih =>
    cases rightFirst with
    | nil => simp only [List.length_cons, List.length_nil] at length; omega
    | cons y ys =>
      simp only [List.length_cons, Nat.succ.injEq] at length
      exact ih ys length (accumulator + x * y)

theorem partial_dot_common_denominator {n count : Nat} (left right : Vector n) (bound : count ≤ n)
    (leftDen rightDen : Int) (leftCommon : ∀ i, HasDenominator (left i) leftDen)
    (rightCommon : ∀ i, HasDenominator (right i) rightDen) :
    HasDenominator (partialDot left right bound) (leftDen * rightDen) := by
  rw [partial_dot_sum]
  apply sum_same_denominator
  intro i _
  exact mul_denominators _ _ _ _ (leftCommon _) (rightCommon _)

theorem partial_dot_value_bound {n count : Nat} (left right : Vector n) (bound : count ≤ n)
    (leftBits rightBits : Nat) (leftBound : ∀ i, |left i| ≤ (2 : Rat) ^ leftBits)
    (rightBound : ∀ i, |right i| ≤ (2 : Rat) ^ rightBits) :
    |partialDot left right bound| ≤ (2 : Rat) ^ (n + leftBits + rightBits) := by
  have countBound : (count : Rat) ≤ (n : Rat) := by exact_mod_cast bound
  have dimension : (n : Rat) ≤ (2 : Rat) ^ n := by exact_mod_cast (Nat.le_of_lt n.lt_two_pow_self)
  rw [partial_dot_sum]
  calc
    _ ≤ ∑ i : Fin count, |left (i.castLE bound) * right (i.castLE bound)| := Finset.abs_sum_le_sum_abs _ _
    _ ≤ ∑ _i : Fin count, (2 : Rat) ^ (leftBits + rightBits) := by
      apply Finset.sum_le_sum
      intro i _
      rw [abs_mul, pow_add]
      exact mul_le_mul (leftBound _) (rightBound _) (abs_nonneg _) (by positivity)
    _ = (count : Rat) * (2 : Rat) ^ (leftBits + rightBits) := by simp
    _ ≤ (n : Rat) * (2 : Rat) ^ (leftBits + rightBits) := mul_le_mul_of_nonneg_right countBound (by positivity)
    _ ≤ (2 : Rat) ^ n * (2 : Rat) ^ (leftBits + rightBits) := mul_le_mul_of_nonneg_right dimension (by positivity)
    _ = (2 : Rat) ^ (n + leftBits + rightBits) := by rw [← pow_add]; congr 1; omega

theorem partial_dot_representation {n count : Nat} (left right : Vector n) (bound : count ≤ n)
    (leftDen rightDen : Int) (leftPositive : 0 < leftDen) (rightPositive : 0 < rightDen)
    (leftCommon : ∀ i, HasDenominator (left i) leftDen) (rightCommon : ∀ i, HasDenominator (right i) rightDen)
    (leftDenBits rightDenBits leftBits rightBits : Nat)
    (leftDenBound : leftDen ≤ (2 : Int) ^ leftDenBits) (rightDenBound : rightDen ≤ (2 : Int) ^ rightDenBits)
    (leftBound : ∀ i, |left i| ≤ (2 : Rat) ^ leftBits) (rightBound : ∀ i, |right i| ≤ (2 : Rat) ^ rightBits) :
    ((partialDot left right bound).den : Int) ≤ (2 : Int) ^ (leftDenBits + rightDenBits) ∧
      |(partialDot left right bound).num| ≤ (2 : Int) ^ (n + leftBits + rightBits + (leftDenBits + rightDenBits)) := by
  apply binary_representation_bound _ _ (mul_pos leftPositive rightPositive)
    (partial_dot_common_denominator left right bound leftDen rightDen leftCommon rightCommon)
  · rw [pow_add]
    exact mul_le_mul leftDenBound rightDenBound (le_of_lt rightPositive) (by positivity)
  · exact partial_dot_value_bound left right bound leftBits rightBits leftBound rightBound

theorem partial_dot_pair_height {n count : Nat} (left right : Vector n) (bound : count ≤ n)
    (leftDen rightDen : Int) (leftPositive : 0 < leftDen) (rightPositive : 0 < rightDen)
    (leftCommon : ∀ i, HasDenominator (left i) leftDen) (rightCommon : ∀ i, HasDenominator (right i) rightDen)
    (leftDenBits rightDenBits leftBits rightBits : Nat)
    (leftDenBound : leftDen ≤ (2 : Int) ^ leftDenBits) (rightDenBound : rightDen ≤ (2 : Int) ^ rightDenBits)
    (leftBound : ∀ i, |left i| ≤ (2 : Rat) ^ leftBits) (rightBound : ∀ i, |right i| ≤ (2 : Rat) ^ rightBits) :
    Height (canonical (partialDot left right bound)) (n + leftBits + rightBits + (leftDenBits + rightDenBits)) := by
  have representation := partial_dot_representation left right bound leftDen rightDen leftPositive rightPositive
    leftCommon rightCommon leftDenBits rightDenBits leftBits rightBits leftDenBound rightDenBound leftBound rightBound
  exact canonical_height _ _ representation.2 (le_trans representation.1 (pow_le_pow_right₀ (by norm_num) (by omega)))

end Cryptopals.LllDotAccumulatorBounds62
