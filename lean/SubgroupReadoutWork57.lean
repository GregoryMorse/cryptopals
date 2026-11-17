import SubgroupReadout57

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.SubgroupReadoutWork57
open SubgroupCrt57 SubgroupConfinement

def matchingResidues {G Tag : Type} [Monoid G] [DecidableEq Tag]
    (base : G) (tag : G → Tag) (observed : Tag) (order : Nat) : List Nat :=
  (List.range order).filter fun guess => decide (tag (base ^ guess) = observed)

theorem actual_residue_retained {G Tag : Type} [Group G] [DecidableEq Tag]
    (base : G) (tag : G → Tag) (observed : Tag) (order secret : Nat)
    (positive : 0 < order) (exactOrder : orderOf base = order)
    (honest : observed = tag (base ^ secret)) :
    secret % order ∈ matchingResidues base tag observed order := by
  have same : base ^ (secret % order) = base ^ secret := by rw [← exactOrder, pow_mod_orderOf]
  simp only [matchingResidues, List.mem_filter, List.mem_range, decide_eq_true_eq]
  exact ⟨Nat.mod_lt _ positive, by rw [same, honest]⟩

theorem every_match_is_actual {G Tag : Type} [Monoid G] [DecidableEq Tag]
    (base : G) (tag : G → Tag) (observed : Tag) (order secret guess : Nat)
    (present : guess ∈ matchingResidues base tag observed order)
    (separated : ∀ candidate < order, candidate ≠ secret % order → tag (base ^ candidate) ≠ observed) :
    guess = secret % order := by
  have known : guess < order ∧ tag (base ^ guess) = observed := by simpa only
    [matchingResidues, List.mem_filter, List.mem_range, decide_eq_true_eq] using present
  by_contra different
  exact separated guess known.1 different known.2

def countedFold : List Congruence → State → Option State × Nat
  | [], state => (some state, 0)
  | first :: rest, state =>
      match step state first with
      | none => (none, 1)
      | some next =>
          let tail := countedFold rest next
          (tail.1, tail.2 + 1)

theorem fold_result (inputs : List Congruence) (state : State) :
    (countedFold inputs state).1 = fold inputs state := by
  induction inputs generalizing state with
  | nil => rfl
  | cons first rest ih =>
      cases next : step state first with
      | none => simp [countedFold, fold, next]
      | some next => simp [countedFold, fold, next, ih]

theorem fold_work (inputs : List Congruence) (state : State) :
    (countedFold inputs state).2 ≤ inputs.length := by
  induction inputs generalizing state with
  | nil => simp [countedFold]
  | cons first rest ih =>
      cases transition : step state first with
      | none => simp [countedFold, transition]
      | some nextState => simpa only [countedFold, transition, List.length_cons] using Nat.add_le_add_right (ih nextState) 1

def countedSeed (order : Nat) : Nat → Nat → Option Nat × Nat
  | 0, _ => (none, 0)
  | fuel + 1, candidate =>
      if SubgroupPlan57.seedAccepted order candidate then (some candidate, 1)
      else
        let tail := countedSeed order fuel (candidate + 1)
        (tail.1, tail.2 + 1)

theorem seed_result (order fuel candidate : Nat) :
    (countedSeed order fuel candidate).1 = SubgroupPlan57.seedFrom order fuel candidate := by
  induction fuel generalizing candidate with
  | zero => rfl
  | succ fuel ih => simp only [countedSeed, SubgroupPlan57.seedFrom]; split <;> simp [ih]

theorem seed_return_work (order fuel candidate found : Nat)
    (returned : (countedSeed order fuel candidate).1 = some found) :
    candidate ≤ found ∧ (countedSeed order fuel candidate).2 = found - candidate + 1 := by
  induction fuel generalizing candidate with
  | zero => simp [countedSeed] at returned
  | succ fuel ih =>
      by_cases accepted : SubgroupPlan57.seedAccepted order candidate
      · have known := returned
        rw [countedSeed, ite_eq_left accepted] at known
        have same : candidate = found := Option.some.inj known
        subst found
        rw [countedSeed, ite_eq_left accepted]
        simp
      · have later : (countedSeed order fuel (candidate + 1)).1 = some found := by
          simpa only [countedSeed, accepted, ite_false] using returned
        have tail := ih (candidate + 1) later
        simp only [countedSeed, accepted, ite_false, tail.2]
        omega

theorem official_seed_work (order : Nat) (member : order ∈ SubgroupPlan57.factorPlan) :
    (countedSeed order (fieldModulus - 2) 2).1 = some (hostCandidate order) ∧
      (countedSeed order (fieldModulus - 2) 2).2 ≤ 4 := by
  have found : (countedSeed order (fieldModulus - 2) 2).1 = some (hostCandidate order) := by
    rw [seed_result]
    exact (SubgroupPlan57.computed_seed_exact_order order member).1
  have price := (seed_return_work order (fieldModulus - 2) 2 (hostCandidate order) found).2
  refine ⟨found, ?_⟩
  rw [price]
  unfold hostCandidate
  split <;> omega

theorem computed_seed_base_value (order : Nat) (member : order ∈ SubgroupPlan57.factorPlan) :
    (certifiedHostBase order : ZMod fieldModulus) =
      (ModularArithmetic.powMod ((SubgroupPlan57.firstSeed order).getD 0)
        ((fieldModulus - 1) / order) fieldModulus : ZMod fieldModulus) := by
  rw [(SubgroupPlan57.computed_seed_exact_order order member).1]
  simp only [Option.getD_some]
  have present : order ∈ factors := by simpa only [SubgroupPlan57.official_factor_plan] using member
  unfold certifiedHostBase
  rw [dite_eq_left present]
  rfl

def seedTests (orders : List Nat) : Nat :=
  (orders.map fun order => (countedSeed order (fieldModulus - 2) 2).2).sum

theorem selected_seed_tests (orders : List Nat)
    (selected : ∀ order ∈ orders, order ∈ SubgroupPlan57.factorPlan) : seedTests orders ≤ orders.length * 4 := by
  induction orders with
  | nil => simp [seedTests]
  | cons first rest ih =>
      have head := (official_seed_work first (selected first (by simp))).2
      have tail := ih (fun order member => selected order (by simp [member]))
      simp only [seedTests, List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
      change _ + seedTests rest ≤ _
      omega

theorem official_total_seed_tests : seedTests SubgroupPlan57.factorPlan ≤ 48 := by
  have bound := selected_seed_tests SubgroupPlan57.factorPlan (fun _ member => member)
  simpa only [SubgroupPlan57.official_plan_query_count] using bound

theorem official_crt_steps (secret : Nat) :
    (countedFold (SubgroupReadout57.records secret SubgroupPlan57.factorPlan) (0, 1)).2 ≤ 12 := by
  have bound := fold_work (SubgroupReadout57.records secret SubgroupPlan57.factorPlan) (0, 1)
  simpa only [SubgroupReadout57.records, List.length_map, SubgroupPlan57.official_plan_query_count] using bound

end Cryptopals.SubgroupReadoutWork57
