import GroupPrimePowerDigits
import SquarefreeSourceGroupSearch
import FactoredGroupOrder

set_option autoImplicit false

/-! Complete computed base-radix lifting. The secret exponent is absent
from every program definition. Work counts BSGS table/probe iterations;
group powering, inversion and final verification are separate operations.
-/
namespace Cryptopals.GroupPrimePowerLifting

variable {G : Type*} [CommGroup G] [DecidableEq G]

def digitTarget (base target : G) (period radix index recovered : Nat) : G :=
  (target / base^recovered)^(period / radix^(index+1))

def liftFrom (base target gamma : G) (period radix : Nat) :
    Nat → Nat → Nat → Option Nat × Nat
  | 0, _, recovered => (some recovered, 0)
  | remaining+1, index, recovered =>
      let first := SquarefreeSourceGroupSearch.search gamma
        (digitTarget base target period radix index recovered) radix
      match first.1 with
      | none => (none, first.2)
      | some digit =>
          let tail := liftFrom base target gamma period radix remaining
            (index+1) (recovered+digit*radix^index)
          (tail.1, first.2+tail.2)

theorem lift_cost_le (base target gamma : G) (period radix remaining index recovered : Nat) :
    (liftFrom base target gamma period radix remaining index recovered).2 ≤
      remaining*(2*SquarefreeSourceGroupSearch.ceilingWidth radix+1) := by
  induction remaining generalizing index recovered with
  | zero => simp only [liftFrom, Nat.zero_mul, le_refl]
  | succ remaining ih =>
      have first := SquarefreeSourceGroupSearch.search_cost_le gamma
        (digitTarget base target period radix index recovered) radix
      cases result : (SquarefreeSourceGroupSearch.search gamma
          (digitTarget base target period radix index recovered) radix).1 with
      | none =>
          simp only [liftFrom, result]
          nlinarith
      | some digit =>
          have tail := ih (index+1) (recovered+digit*radix^index)
          simp only [liftFrom, result]
          nlinarith

theorem lift_recovers (base target : G) (period radix exponent remaining index : Nat)
    (periodPositive : 0 < period) (radixValid : 2 ≤ radix)
    (exactOrder : orderOf base = period)
    (divides : radix^(index+remaining) ∣ period)
    (targetValue : target = base^exponent) :
    (liftFrom base target (base^(period/radix)) period radix remaining index
      (exponent % radix^index)).1 = some (exponent % radix^(index+remaining)) ∧
    (liftFrom base target (base^(period/radix)) period radix remaining index
      (exponent % radix^index)).2 ≤
        remaining*(2*SquarefreeSourceGroupSearch.ceilingWidth radix) := by
  induction remaining generalizing index with
  | zero => simp only [liftFrom, Nat.add_zero, Nat.zero_mul, le_refl, and_self]
  | succ remaining ih =>
      have positive : 0 < radix := by omega
      have powerDivides : radix^(index+1) ∣ period :=
        GroupPrimePowerDigits.lower_power_divides radix (index+(remaining+1))
          (index+1) period (by omega) divides
      have radixDivides : radix ∣ period := by
        simpa only [pow_one] using
          GroupPrimePowerDigits.lower_power_divides radix (index+(remaining+1))
            1 period (by omega) divides
      have gammaOrder := FactoredGroupOrder.projected_order base period radix
        periodPositive exactOrder radixDivides
      have projection := GroupPrimePowerDigits.projected_digit base target period
        radix exponent index positive powerDivides gammaOrder targetValue
      have first := SquarefreeSourceGroupSearch.search_recovers_with_cost
        (base^(period/radix))
        (digitTarget base target period radix index (exponent % radix^index))
        radix (exponent / radix^index % radix) positive gammaOrder
        (Nat.mod_lt _ positive) projection
      have tail := ih (index+1) (by simpa only [Nat.add_assoc, Nat.add_comm,
        Nat.add_left_comm] using divides)
      have nextIndex : index+1+remaining = index+(remaining+1) := by omega
      constructor
      · simpa only [liftFrom, first.1, GroupPrimePowerDigits.digit_update,
          nextIndex] using tail.1
      · simp only [liftFrom, first.1, GroupPrimePowerDigits.digit_update]
        have tailCost := tail.2
        nlinarith [first.2]

def localLog (base target : G) (period radix exponent : Nat) : Option Nat × Nat :=
  if 0 < period ∧ 2 ≤ radix ∧ radix^exponent ∣ period then
    let report := liftFrom base target (base^(period/radix)) period radix exponent 0 0
    match report.1 with
    | none => (none, report.2)
    | some residue =>
        if residue < radix^exponent ∧
            (base^(period / radix^exponent))^residue = target^(period / radix^exponent) then
          (some residue, report.2)
        else (none, report.2)
  else (none, 0)

theorem local_log_sound (base target : G) (period radix exponent residue : Nat)
    (returned : (localLog base target period radix exponent).1 = some residue) :
    residue < radix^exponent ∧
      (base^(period / radix^exponent))^residue = target^(period / radix^exponent) := by
  by_cases valid : 0 < period ∧ 2 ≤ radix ∧ radix^exponent ∣ period
  · simp only [localLog, valid] at returned
    cases report : (liftFrom base target (base^(period/radix)) period radix exponent 0 0).1 with
    | none => simp only [report] at returned; cases returned
    | some value =>
        simp only [report] at returned
        by_cases accepted : value < radix^exponent ∧
            (base^(period / radix^exponent))^value = target^(period / radix^exponent)
        · simp only [accepted] at returned
          cases returned
          exact accepted
        · simp only [accepted, ite_false] at returned
          cases returned
  · simp only [localLog, valid, ite_false] at returned
    cases returned

theorem local_log_recovers (base target : G) (period radix power exponent : Nat)
    (periodPositive : 0 < period) (radixValid : 2 ≤ radix)
    (exactOrder : orderOf base = period) (divides : radix^power ∣ period)
    (targetValue : target = base^exponent) :
    (localLog base target period radix power).1 = some (exponent % radix^power) ∧
    (localLog base target period radix power).2 ≤
      power*(2*SquarefreeSourceGroupSearch.ceilingWidth radix) := by
  have complete := lift_recovers base target period radix exponent power 0
    periodPositive radixValid exactOrder (by simpa only [Nat.zero_add] using divides) targetValue
  simp only [Nat.zero_add, pow_zero, Nat.mod_one] at complete
  have positive : 0 < radix := by omega
  have within := Nat.mod_lt exponent (pow_pos positive power)
  have projectedOrder := FactoredGroupOrder.projected_order base period (radix^power)
    periodPositive exactOrder divides
  have projectedTarget : target^(period / radix^power) =
      (base^(period / radix^power))^(exponent % radix^power) := by
    rw [targetValue, pow_right_comm]
    have periodic := pow_mod_orderOf (base^(period / radix^power)) exponent
    simpa only [projectedOrder] using periodic.symm
  simpa only [localLog, periodPositive, radixValid, divides, and_self,
    ite_true, complete.1, within, projectedTarget] using complete

theorem local_log_cost_le (base target : G) (period radix exponent : Nat) :
    (localLog base target period radix exponent).2 ≤
      exponent*(2*SquarefreeSourceGroupSearch.ceilingWidth radix+1) := by
  have bound := lift_cost_le base target (base^(period/radix)) period radix exponent 0 0
  unfold localLog
  split_ifs with valid
  · cases result : (liftFrom base target (base^(period/radix)) period radix exponent 0 0).1 with
    | none => simpa only [result] using bound
    | some residue =>
        simp only [result]
        split_ifs <;> exact bound
  · exact Nat.zero_le _

end Cryptopals.GroupPrimePowerLifting
