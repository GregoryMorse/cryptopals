import SubgroupSource57
import SubgroupPlan57
import GeneralizedCrtCorrectness

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.SubgroupReadout57
open SubgroupCrt57

variable {G Tag : Type} [CommGroup G] [DecidableEq G] [DecidableEq Tag]

/-- Only observations, bases and publicElement parameters enter the client. -/
def collect (bases : Nat → G) (tag : Nat → G → Tag) (observed : Nat → Tag) :
    List Nat → Option (List Congruence) × Nat
  | [] => (some [], 0)
  | order :: rest =>
      let first := SubgroupSource57.scanFrom (bases order) (tag order) (observed order) order 0 1
      match first.1 with
      | none => (none, first.2)
      | some residue =>
          let tail := collect bases tag observed rest
          (tail.1.map (fun records => ((residue : Int), order) :: records), first.2 + tail.2)

def records (secret : Nat) (orders : List Nat) : List Congruence :=
  orders.map fun order => ((secret % order : Nat), order)

omit [DecidableEq G] in
theorem collection_work (bases : Nat → G) (tag : Nat → G → Tag) (observed : Nat → Tag)
    (orders : List Nat) : (collect bases tag observed orders).2 ≤ orders.sum := by
  induction orders with
  | nil => simp [collect]
  | cons order rest ih =>
      have first := SubgroupSource57.scan_count_bounded (bases order) (tag order) (observed order) order 0 1
      simp only [collect]
      split <;> simp only [List.sum_cons] <;> omega

omit [DecidableEq G] in
theorem collection_recovers (bases : Nat → G) (tag : Nat → G → Tag) (observed : Nat → Tag)
    (orders : List Nat) (secret : Nat)
    (positive : ∀ order ∈ orders, 0 < order)
    (exactOrder : ∀ order ∈ orders, orderOf (bases order) = order)
    (honest : ∀ order ∈ orders, observed order = tag order (bases order ^ secret))
    (separated : ∀ order ∈ orders, ∀ guess < order, guess ≠ secret % order →
      tag order (bases order ^ guess) ≠ observed order) :
    (collect bases tag observed orders).1 = some (records secret orders) := by
  induction orders with
  | nil => rfl
  | cons order rest ih =>
      have member : order ∈ order :: rest := by simp
      have first := SubgroupSource57.scan_recovers_no_false_match (bases order) order secret (tag order)
        (positive order member) (exactOrder order member)
        (fun guess within wrong => by rw [← honest order member]; exact separated order member guess within wrong)
      change (SubgroupSource57.scanFrom (bases order) (tag order) (tag order (bases order ^ secret)) order 0 1).1 = _ at first
      rw [← honest order member] at first
      have tail := ih (fun value inside => positive value (by simp [inside]))
        (fun value inside => exactOrder value (by simp [inside]))
        (fun value inside => honest value (by simp [inside]))
        (fun value inside => separated value (by simp [inside]))
      simp only [collect, first, tail, records, List.map_cons, Option.map_some]

theorem records_consistent (orders : List Nat) (secret : Nat)
    (positive : ∀ order ∈ orders, 0 < order) : Consistent (secret : Int) (records secret orders) := by
  intro input member
  obtain ⟨order, present, rfl⟩ := List.mem_map.mp member
  refine ⟨positive order present, ?_⟩
  change (secret : Int) % (order : Int) = ((secret % order : Nat) : Int) % (order : Int)
  simpa only [Int.natCast_emod] using
    (congrArg (fun value : Nat => (value : Int)) (Nat.mod_mod secret order)).symm

def client (bases : Nat → G) (tag : Nat → G → Tag) (observed : Nat → Tag)
    (orders : List Nat) (bound : Nat) (generator publicElement : G) : Option Nat := do
  let constraints ← (collect bases tag observed orders).1
  let state ← SubgroupCrt57.run constraints
  if bound ≤ state.2 ∧ 0 ≤ state.1 ∧ state.1.toNat < bound ∧ generator ^ state.1.toNat = publicElement
    then some state.1.toNat else none

theorem complete_client (bases : Nat → G) (tag : Nat → G → Tag) (observed : Nat → Tag)
    (orders : List Nat) (bound secret : Nat) (generator publicElement : G)
    (nonempty : orders ≠ []) (positive : ∀ order ∈ orders, 0 < order)
    (exactOrder : ∀ order ∈ orders, orderOf (bases order) = order)
    (honest : ∀ order ∈ orders, observed order = tag order (bases order ^ secret))
    (separated : ∀ order ∈ orders, ∀ guess < order, guess ≠ secret % order →
      tag order (bases order ^ guess) ≠ observed order)
    (wide : bound ≤ orders.foldl Nat.lcm 1) (within : secret < bound)
    (publicValue : publicElement = generator ^ secret) :
    client bases tag observed orders bound generator publicElement = some secret ∧
      (collect bases tag observed orders).2 ≤ orders.sum := by
  have collected := collection_recovers bases tag observed orders secret positive exactOrder honest separated
  have constraints := records_consistent orders secret positive
  have nonemptyRecords : records secret orders ≠ [] := by simpa [records] using nonempty
  have assembled := SubgroupCrt57.run_recovers_actual (secret : Int) (records secret orders) nonemptyRecords constraints
  have period : periodFrom (records secret orders) 1 = orders.foldl Nat.lcm 1 :=
    period_of_mapped_records orders (fun order => (secret % order : Nat)) 1
  rw [period] at assembled
  have positiveSecret : (0 : Int) ≤ secret := Int.natCast_nonneg secret
  have limit : (secret : Int) < (orders.foldl Nat.lcm 1 : Nat) := by exact_mod_cast (lt_of_lt_of_le within wide)
  rw [Int.emod_eq_of_lt positiveSecret limit] at assembled
  refine ⟨?_, collection_work bases tag observed orders⟩
  rw [client, collected]
  change (SubgroupCrt57.run (records secret orders)).bind _ = some secret
  rw [assembled]
  simp [wide, within, publicValue]

theorem official_lcm_wide :
    SubgroupConfinement.baseOrder ≤ SubgroupPlan57.factorPlan.foldl Nat.lcm 1 := by
  rw [SubgroupPlan57.official_factor_plan]
  decide +kernel

theorem official_complete {Tag : Type} [DecidableEq Tag]
    (tag : Nat → (ZMod SubgroupConfinement.fieldModulus)ˣ → Tag) (observed : Nat → Tag)
    (secret : Nat) (generator publicElement : (ZMod SubgroupConfinement.fieldModulus)ˣ)
    (within : secret < SubgroupConfinement.baseOrder) (publicValue : publicElement = generator ^ secret)
    (honest : ∀ order ∈ SubgroupPlan57.factorPlan,
      observed order = tag order (SubgroupConfinement.certifiedHostBase order ^ secret))
    (separated : ∀ order ∈ SubgroupPlan57.factorPlan, ∀ guess < order, guess ≠ secret % order →
      tag order (SubgroupConfinement.certifiedHostBase order ^ guess) ≠ observed order) :
    client SubgroupConfinement.certifiedHostBase tag observed SubgroupPlan57.factorPlan
      SubgroupConfinement.baseOrder generator publicElement = some secret ∧
    (collect SubgroupConfinement.certifiedHostBase tag observed SubgroupPlan57.factorPlan).2 ≤ 268069 := by
  have result := complete_client SubgroupConfinement.certifiedHostBase tag observed SubgroupPlan57.factorPlan
    SubgroupConfinement.baseOrder secret generator publicElement
    (by rw [SubgroupPlan57.official_factor_plan]; decide)
    (fun order member => by
      rw [SubgroupPlan57.official_factor_plan] at member
      exact Nat.pos_of_ne_zero (SubgroupConfinement.factors_nonzero order member))
    (fun order member => (SubgroupPlan57.computed_seed_exact_order order member).2)
    honest separated official_lcm_wide within publicValue
  exact ⟨result.1, by simpa only [SubgroupPlan57.official_plan_comparison_budget] using result.2⟩

end Cryptopals.SubgroupReadout57
