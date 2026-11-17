import Confinement58Selection
import SubgroupPlan57

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 65536

namespace Cryptopals.ConfinementPlan58
open Kangaroo ModularArithmetic

/-- The published cofactor, scanned by the manual trial-divisor algorithm. -/
def factorPlan : List Nat :=
  SubgroupPlan57.trialFrom 65535 32768 2 ((fieldModulus - 1) / subgroupOrder)

set_option maxHeartbeats 0 in
theorem official_factor_plan : factorPlan = Confinement58.factors := by
  decide +kernel

theorem official_plan_counts : factorPlan.length = 7 ∧ factorPlan.sum = 174198 ∧
    factorPlan.foldl Nat.lcm 1 = confinementModulus := by
  rw [official_factor_plan]
  decide +kernel

abbrev seedAccepted (order candidate : Nat) : Prop :=
  let element := powMod candidate ((fieldModulus - 1) / order) fieldModulus
  element ≠ 1 ∧ powMod element order fieldModulus = 1

def seedFrom (order : Nat) : Nat → Nat → Option Nat × Nat
  | 0, _ => (none, 0)
  | fuel + 1, candidate =>
      if seedAccepted order candidate then (some candidate, 1)
      else
        let tail := seedFrom order fuel (candidate + 1)
        (tail.1, tail.2 + 1)

theorem seed_success_stable (order fuel candidate found : Nat)
    (success : (seedFrom order fuel candidate).1 = some found) (extra : Nat) :
    (seedFrom order (fuel + extra) candidate).1 = some found := by
  induction fuel generalizing candidate with
  | zero => simp [seedFrom] at success
  | succ fuel ih =>
      by_cases accepted : seedAccepted order candidate
      · rw [Nat.succ_add, seedFrom, ite_eq_left accepted]
        rw [seedFrom, ite_eq_left accepted] at success
        exact success
      · simpa only [Nat.succ_add, seedFrom, accepted, ite_false] using
          ih (candidate + 1) (by simpa only [seedFrom, accepted, ite_false] using success)

theorem seed_return_work (order fuel candidate found : Nat)
    (returned : (seedFrom order fuel candidate).1 = some found) :
    candidate ≤ found ∧ (seedFrom order fuel candidate).2 = found - candidate + 1 := by
  induction fuel generalizing candidate with
  | zero => simp [seedFrom] at returned
  | succ fuel ih =>
      by_cases accepted : seedAccepted order candidate
      · have known := returned
        rw [seedFrom, ite_eq_left accepted] at known
        have same : candidate = found := Option.some.inj known
        subst found
        rw [seedFrom, ite_eq_left accepted]
        simp
      · have tail := ih (candidate + 1) (by simpa only [seedFrom, accepted, ite_false] using returned)
        simp only [seedFrom, accepted, ite_false, tail.2]
        omega

def candidate (order : Nat) : Nat := if order = 2 then 5 else 2

set_option maxHeartbeats 0 in
theorem four_candidates_suffice : ∀ order ∈ Confinement58.factors,
    (seedFrom order 4 2).1 = some (candidate order) := by
  decide +kernel

def firstSeed (order : Nat) : Option Nat × Nat := seedFrom order (fieldModulus - 2) 2

theorem first_seed_computed (order : Nat) (member : order ∈ factorPlan) :
    (firstSeed order).1 = some (candidate order) ∧ (firstSeed order).2 ≤ 4 := by
  rw [official_factor_plan] at member
  have fuel : fieldModulus - 2 = 4 + (fieldModulus - 6) := by
    have large : 6 ≤ fieldModulus := by decide
    omega
  have found : (firstSeed order).1 = some (candidate order) := by
    rw [firstSeed, fuel]
    exact seed_success_stable order 4 2 (candidate order) (four_candidates_suffice order member) _
  refine ⟨found, ?_⟩
  have price := (seed_return_work order (fieldModulus - 2) 2 (candidate order) found).2
  change (seedFrom order (fieldModulus - 2) 2).2 ≤ 4
  rw [price]
  unfold candidate
  split <;> omega

theorem computed_seed_base_value (order : Nat) (member : order ∈ factorPlan) :
    (Confinement58.hostBase order : ZMod fieldModulus) =
      (powMod ((firstSeed order).1.getD 0) ((fieldModulus - 1) / order) fieldModulus : ZMod fieldModulus) := by
  rw [(first_seed_computed order member).1]
  simp only [Option.getD_some]
  rw [official_factor_plan] at member
  simp only [Confinement58.factors, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals simp only [Confinement58.hostBase, candidate, ↓reduceIte, ZMod.coe_unitOfCoprime]
  · exact congrArg (fun value : Nat => (value : ZMod fieldModulus)) Confinement58.witness2_from_host_candidate.symm
  · exact congrArg (fun value : Nat => (value : ZMod fieldModulus)) Confinement58.witness12457_from_host_candidate.symm
  · exact congrArg (fun value : Nat => (value : ZMod fieldModulus)) Confinement58.witness14741_from_host_candidate.symm
  · exact congrArg (fun value : Nat => (value : ZMod fieldModulus)) Confinement58.witness18061_from_host_candidate.symm
  · exact congrArg (fun value : Nat => (value : ZMod fieldModulus)) Confinement58.witness31193_from_host_candidate.symm
  · exact congrArg (fun value : Nat => (value : ZMod fieldModulus)) Confinement58.witness33941_from_host_candidate.symm
  · exact congrArg (fun value : Nat => (value : ZMod fieldModulus)) Confinement58.witness63803_from_host_candidate.symm

theorem computed_base_order (order : Nat) (member : order ∈ factorPlan) :
    orderOf (Confinement58.hostBase order) = order := by
  exact Confinement58.host_base_order order (by simpa only [official_factor_plan] using member)

def seedTests (orders : List Nat) : Nat := (orders.map fun order => (firstSeed order).2).sum

theorem selected_seed_tests (orders : List Nat) (selected : ∀ order ∈ orders, order ∈ factorPlan) :
    seedTests orders ≤ orders.length * 4 := by
  induction orders with
  | nil => simp [seedTests]
  | cons first rest ih =>
      have head := (first_seed_computed first (selected first (by simp))).2
      have tail := ih (fun order member => selected order (by simp [member]))
      simp only [seedTests, List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
      change _ + seedTests rest ≤ _
      omega

theorem official_seed_tests : seedTests factorPlan ≤ 28 := by
  simpa only [official_plan_counts.1] using selected_seed_tests factorPlan (fun _ member => member)

end Cryptopals.ConfinementPlan58
