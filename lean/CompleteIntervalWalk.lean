import FiniteIntervalWalk
import BoundedSearchBudget

set_option autoImplicit false

/-! The computed finite walk, complete shifted BSGS and their separate
costs. No secret exponent or successful fast-path premise is an input. -/
namespace Cryptopals.CompleteIntervalWalk

variable {G : Type*} [CommGroup G] [DecidableEq G]

def trial (base target : G) (jump : G → Nat) (lower upper tameFuel wildFuel : Nat) :
    Option Nat × Nat :=
  let tame := FiniteIntervalWalk.walk base jump tameFuel (base^upper, 0)
  let wild := FiniteIntervalWalk.chase base target jump lower upper
    (upper-lower+tame.2) tame wildFuel (target, 0)
  (wild.1, tameFuel+wild.2)

theorem trial_sound (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel value : Nat)
    (returned : (trial base target jump lower upper tameFuel wildFuel).1 = some value) :
    lower ≤ value ∧ value ≤ upper ∧ base^value = target := by
  exact FiniteIntervalWalk.chase_sound base target jump lower upper _ wildFuel value _ _ returned

theorem trial_cost_le (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel : Nat) :
    (trial base target jump lower upper tameFuel wildFuel).2 ≤ tameFuel+wildFuel := by
  exact Nat.add_le_add_left
    (FiniteIntervalWalk.chase_cost_le base target jump lower upper _ wildFuel _ _) tameFuel

omit [DecidableEq G] in
theorem interval_power_unique (base target : G) (lower upper left right : Nat)
    (leftBounds : lower ≤ left ∧ left ≤ upper) (rightBounds : lower ≤ right ∧ right ≤ upper)
    (orderBound : upper-lower < orderOf base)
    (leftValue : base^left = target) (rightValue : base^right = target) : left = right := by
  have leftSplit : base^left = base^lower * base^(left-lower) := by
    rw [← pow_add, show lower+(left-lower) = left by omega]
  have rightSplit : base^right = base^lower * base^(right-lower) := by
    rw [← pow_add, show lower+(right-lower) = right by omega]
  have same : base^(left-lower) = base^(right-lower) := by
    apply mul_left_cancel
    rw [← leftSplit, ← rightSplit, leftValue, rightValue]
  have offsets := pow_injOn_Iio_orderOf
    (lt_of_le_of_lt (Nat.sub_le_sub_right leftBounds.2 lower) orderBound)
    (lt_of_le_of_lt (Nat.sub_le_sub_right rightBounds.2 lower) orderBound) same
  omega

/-- Counts are (walk updates, BSGS table/probe iterations). -/
def solve (base target : G) (jump : G → Nat) (lower upper tameFuel wildFuel : Nat) :
    Option Nat × (Nat × Nat) :=
  if lower ≤ upper then
    let fast := trial base target jump lower upper tameFuel wildFuel
    match fast.1 with
    | some value => (some value, (fast.2, 0))
    | none =>
        let complete := BoundedSearchBudget.boundedLogCounted base (target/base^lower) (upper-lower)
        (complete.1.map (fun offset => lower+offset), (fast.2, complete.2))
  else (none, (0, 0))

theorem solve_sound (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel value : Nat)
    (returned : (solve base target jump lower upper tameFuel wildFuel).1 = some value) :
    lower ≤ value ∧ value ≤ upper ∧ base^value = target := by
  by_cases ordered : lower ≤ upper
  · cases report : (trial base target jump lower upper tameFuel wildFuel).1 with
    | some answer =>
        have same : answer = value := by
          simpa only [solve, ordered, report, ite_true, Option.some.injEq] using returned
        subst answer
        exact trial_sound base target jump lower upper tameFuel wildFuel value report
    | none =>
        have fallback : IncrementalBabyTable.walkHostShiftedLog base target lower upper = some value := by
          simpa only [solve, ordered, report, ite_true, BoundedSearchBudget.counted_search_result,
            IncrementalBabyTable.walkHostShiftedLog] using returned
        exact IncrementalBabyTable.walk_host_shifted_sound base target lower upper value ordered fallback
  · simp only [solve, ordered, ite_false] at returned
    cases returned

theorem complete_recovery (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel exponent : Nat)
    (bounds : lower ≤ exponent ∧ exponent ≤ upper)
    (targetValue : target = base^exponent) (orderBound : upper-lower < orderOf base) :
    (solve base target jump lower upper tameFuel wildFuel).1 = some exponent := by
  have ordered : lower ≤ upper := bounds.1.trans bounds.2
  cases report : (trial base target jump lower upper tameFuel wildFuel).1 with
  | some value =>
      have checked := trial_sound base target jump lower upper tameFuel wildFuel value report
      have exactValue := interval_power_unique base target lower upper value exponent
        ⟨checked.1, checked.2.1⟩ bounds orderBound checked.2.2 targetValue.symm
      simp only [solve, ordered, report, exactValue, ite_true]
  | none =>
      have fallback := IncrementalBabyTable.walk_host_shifted_recovers_exponent
        base target lower upper exponent bounds targetValue orderBound
      simpa only [solve, ordered, report, ite_true, BoundedSearchBudget.counted_search_result,
        IncrementalBabyTable.walkHostShiftedLog] using fallback

theorem solve_cost_le (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel : Nat) :
    (solve base target jump lower upper tameFuel wildFuel).2.1 ≤ tameFuel+wildFuel ∧
    (solve base target jump lower upper tameFuel wildFuel).2.2 ≤ 2*(Nat.sqrt (upper-lower)+1) := by
  have fast := trial_cost_le base target jump lower upper tameFuel wildFuel
  have fallback := BoundedSearchBudget.counted_search_cost_le base (target/base^lower) (upper-lower)
  unfold solve
  split_ifs
  · cases report : (trial base target jump lower upper tameFuel wildFuel).1 <;>
      simp only [report] <;> exact ⟨fast, by first | exact fallback | exact Nat.zero_le _⟩
  · exact ⟨Nat.zero_le _, Nat.zero_le _⟩

end Cryptopals.CompleteIntervalWalk
