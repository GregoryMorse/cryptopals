import ConcreteDuplicateRSA61Inputs

set_option autoImplicit false
set_option Elab.async false

/-! Source-specific finite loop budget for the two pinned replacement-prime
factor tables. Python and C# build one baby table of `ceil(sqrt factor)`
entries and inspect at most one more giant entry for each factor. This is a
loop-count theorem, not a bit-work price for modular powers, inverses, CRT,
hashing or the full Challenge 61 call tree. -/
namespace Cryptopals.ConcreteRSA61BsgsBudget

open ConcreteDuplicateRSA61Inputs

def factorsP : List Nat :=
  [2, 5077, 185971, 162989, 50873, 28661, 182009, 83117, 37783]

def factorsQ : List Nat :=
  [2, 120551, 37199, 70879, 15329, 77137, 1327, 92987, 74377, 41]

def width (factor : Nat) : Nat :=
  factor.sqrt + if factor.sqrt * factor.sqrt < factor then 1 else 0

def loopBudget (factors : List Nat) : Nat :=
  (factors.map fun factor => 2 * width factor + 1).sum

def powerBudget (factors : List Nat) : Nat :=
  (factors.map fun factor => width factor + 4).sum

theorem factor_products :
    factorsP.prod = p - 1 ∧ factorsQ.prod = q - 1 := by
  decide +kernel

theorem exact_p_widths :
    factorsP.map width = [2, 72, 432, 404, 226, 170, 427, 289, 195] := by
  decide +kernel

theorem exact_q_widths :
    factorsQ.map width = [2, 348, 193, 267, 124, 278, 37, 305, 273, 7] := by
  decide +kernel

theorem exact_loop_budget :
    factorsP.length = 9 ∧ factorsQ.length = 10 ∧
    (factorsP.map width).sum + (factorsQ.map width).sum = 4051 ∧
    loopBudget factorsP + loopBudget factorsQ = 8121 := by
  decide +kernel

theorem exact_power_budget :
    powerBudget factorsP + powerBudget factorsQ + 2 = 4129 := by
  decide +kernel

theorem loop_count_le (baby giant : Nat → Nat)
    (babyBound : ∀ factor ∈ factorsP ++ factorsQ,
      baby factor ≤ width factor)
    (giantBound : ∀ factor ∈ factorsP ++ factorsQ,
      giant factor ≤ width factor + 1) :
    ((factorsP ++ factorsQ).map fun factor => baby factor + giant factor).sum ≤
      8121 := by
  have generic (factors : List Nat)
      (hb : ∀ factor ∈ factors, baby factor ≤ width factor)
      (hg : ∀ factor ∈ factors, giant factor ≤ width factor + 1) :
      (factors.map fun factor => baby factor + giant factor).sum ≤
        loopBudget factors := by
    induction factors with
    | nil => simp [loopBudget]
    | cons factor rest ih =>
        have headB := hb factor (by simp)
        have headG := hg factor (by simp)
        have tail := ih
          (fun value inside => hb value (by simp [inside]))
          (fun value inside => hg value (by simp [inside]))
        simp only [List.map_cons, List.sum_cons, loopBudget] at *
        omega
  have all := generic (factorsP ++ factorsQ) babyBound giantBound
  have split : loopBudget (factorsP ++ factorsQ) =
      loopBudget factorsP + loopBudget factorsQ := by
    simp [loopBudget, List.map_append]
  rw [split] at all
  exact all.trans_eq exact_loop_budget.2.2.2

theorem local_power_calls_le (verificationCalls : Nat → Nat)
    (verifyBound : ∀ factor ∈ factorsP ++ factorsQ,
      verificationCalls factor ≤ width factor + 1) :
    ((factorsP ++ factorsQ).map fun factor =>
      3 + verificationCalls factor).sum + 2 ≤ 4129 := by
  have generic (factors : List Nat)
      (bound : ∀ factor ∈ factors,
        verificationCalls factor ≤ width factor + 1) :
      (factors.map fun factor => 3 + verificationCalls factor).sum ≤
        powerBudget factors := by
    induction factors with
    | nil => simp [powerBudget]
    | cons factor rest ih =>
        have head := bound factor (by simp)
        have tail := ih (fun value inside => bound value (by simp [inside]))
        simp only [List.map_cons, List.sum_cons, powerBudget] at *
        omega
  have all := generic (factorsP ++ factorsQ) verifyBound
  have split : powerBudget (factorsP ++ factorsQ) =
      powerBudget factorsP + powerBudget factorsQ := by
    simp [powerBudget, List.map_append]
  rw [split] at all
  have total := exact_power_budget
  omega

end Cryptopals.ConcreteRSA61BsgsBudget
