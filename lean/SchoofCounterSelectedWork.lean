import SchoofCounterResidueWork
import SchoofCounterRootPolicyWork
import SchoofCounterSelectionWork

set_option autoImplicit false

/-! The actual stopping prefix supplies its own typed two/odd residue
calls. Prime/domain facts come from the supplied certified search stream;
correct residues and successful scans are not inputs. Selection is
independent of the unknown trace. Normal-mode search events include the
last advance; a valid preselected stream has no characteristic skip. -/
namespace Cryptopals.SchoofCounterSelectedWork

open SchoofCounterResidueWork SchoofFreshResidueCollection

variable {p height : Nat} [Fact (Nat.Prime p)]

structure Configuration (p height : Nat) [Fact (Nat.Prime p)] where
  curve : Curve p height
  elementary : Bool
  oddOnly : Bool

def policy (config : Configuration p height) : SchoofCounterRootPolicyWork.Policy :=
  ⟨config.curve.csharp,config.elementary,config.oddOnly⟩

def selection (config : Configuration p height) (inputs : List Nat) :=
  SchoofCounterSelectionWork.select p (SchoofCounterRootPolicyWork.begin (policy config) p).bound
    config.oddOnly inputs 1 0

def convert : (values : List Nat) → (∀ q∈values, Nat.Prime q) → (∀ q∈values, q≠p) → List (Step p)
  | [],_,_ => []
  | q::rest,prime,different =>
      fromPrime q (prime q List.mem_cons_self) (different q List.mem_cons_self)::
        convert rest (fun r member => prime r (List.mem_cons_of_mem q member))
          (fun r member => different r (List.mem_cons_of_mem q member))

theorem converted_indices (values : List Nat) (prime : ∀ q∈values, Nat.Prime q) (different : ∀ q∈values, q≠p) :
    (convert values prime different).map ell=values := by
  induction values with
  | nil => rfl
  | cons q rest ih => simp only [convert,List.map_cons,from_prime_ell,ih]

def steps (config : Configuration p height) (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) : List (Step p) :=
  convert (selection config inputs).chosen
    (fun q member => prime q (SchoofCounterSelectionWork.chosen_member p _ _ inputs 1 0 q member))
    (fun q member => SchoofCounterSelectionWork.chosen_not_field p _ _ inputs 1 0 q member)

theorem selected_indices (config : Configuration p height) (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) :
    (steps config inputs prime).map ell=(selection config inputs).chosen := converted_indices _ _ _

theorem selected_length (config : Configuration p height) (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) :
    (steps config inputs prime).length=(selection config inputs).chosen.length := by
  have same := congrArg List.length (selected_indices config inputs prime)
  simpa only [List.length_map] using same

theorem selected_distinct (config : Configuration p height) (inputs : List Nat)
    (prime : ∀ q∈inputs, Nat.Prime q) (distinct : inputs.Nodup) : ((steps config inputs prime).map ell).Nodup := by
  rw [selected_indices]
  have joined := SchoofCounterSelectionWork.visited_prefix p
    (SchoofCounterRootPolicyWork.begin (policy config) p).bound config.oddOnly inputs 1 0
  change (selection config inputs).visited++(selection config inputs).remaining=inputs at joined
  rw [← joined] at distinct
  have visited := (List.nodup_append.mp distinct).1
  have filtered := SchoofCounterSelectionWork.chosen_filter p
    (SchoofCounterRootPolicyWork.begin (policy config) p).bound config.oddOnly inputs 1 0
  change (selection config inputs).chosen=(selection config inputs).visited.filter (fun q => q≠p) at filtered
  rw [filtered]
  exact visited.filter _

theorem selected_coprime (config : Configuration p height) (inputs : List Nat)
    (prime : ∀ q∈inputs, Nat.Prime q) (distinct : inputs.Nodup) : CoprimePrefix (steps config inputs prime) 1 :=
  coprime_prefix_of_nodup _ 1 (selected_distinct config inputs prime distinct) (by intros; simp)

theorem selected_wide (config : Configuration p height) (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q)
    (wide : 2*(SchoofCounterRootPolicyWork.begin (policy config) p).bound<
      (inputs.filter (fun q => q≠p)).prod) :
    2*(SchoofCounterRootPolicyWork.begin (policy config) p).bound<((steps config inputs prime).map ell).prod := by
  have completed := SchoofCounterSelectionWork.sufficient p _ config.oddOnly inputs 1 0 (by simpa only [Nat.one_mul] using wide)
  have width := (SchoofCounterSelectionWork.done_iff p _ config.oddOnly inputs 1 0).mp completed
  rw [SchoofCounterSelectionWork.final_modulus,Nat.one_mul] at width
  rwa [selected_indices]

theorem prefix_cursor (config : Configuration p height) (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) :
    (selection config inputs).count=(steps config inputs prime).length := by
  rw [selected_length]
  simpa only [selection,Nat.zero_add] using SchoofCounterSelectionWork.final_count p
    (SchoofCounterRootPolicyWork.begin (policy config) p).bound config.oddOnly inputs 1 0

theorem normal_search_inputs (config : Configuration p height) (inputs : List Nat) (normal : config.oddOnly=false) :
    (selection config inputs).searches=(selection config inputs).visited := by
  unfold selection
  rw [normal]
  exact SchoofCounterSelectionWork.normal_searches p _ inputs 1 0

theorem preselected_search_inputs (config : Configuration p height) (inputs : List Nat)
    (preselected : config.oddOnly=true) (distinct : p∉inputs) : (selection config inputs).searches=[] := by
  have filtered : (selection config inputs).searches=(selection config inputs).visited.filter (fun q => q=p) := by
    unfold selection
    rw [preselected]
    exact SchoofCounterSelectionWork.preselected_searches p _ inputs 1 0
  cases observed : (selection config inputs).searches with
    | nil => rfl
    | cons q rest =>
        have member : q∈(selection config inputs).searches := by rw [observed]; exact List.mem_cons_self
        rw [filtered] at member
        have visited := (List.mem_filter.mp member).1
        have same : q=p := of_decide_eq_true (List.mem_filter.mp member).2
        have joined := SchoofCounterSelectionWork.visited_prefix p
          (SchoofCounterRootPolicyWork.begin (policy config) p).bound config.oddOnly inputs 1 0
        change (selection config inputs).visited++(selection config inputs).remaining=inputs at joined
        have source : q∈inputs := by rw [← joined]; exact List.mem_append_left _ visited
        exact False.elim (distinct (same ▸ source))

theorem selected_prime_events (config : Configuration p height) (inputs : List Nat)
    (normal : config.oddOnly=false) (q : Nat) (member : q∈(selection config inputs).chosen) :
    q∈(selection config inputs).searches := by
  rw [normal_search_inputs config inputs normal]
  have filtered := SchoofCounterSelectionWork.chosen_filter p
    (SchoofCounterRootPolicyWork.begin (policy config) p).bound config.oddOnly inputs 1 0
  change (selection config inputs).chosen=(selection config inputs).visited.filter (fun q => q≠p) at filtered
  rw [filtered] at member
  exact (List.mem_filter.mp member).1

theorem selection_cost (config : Configuration p height) (inputs : List Nat) :
    (selection config inputs).work≤SchoofCounterSelectionWork.budget p
      (SchoofCounterRootPolicyWork.begin (policy config) p).bound config.oddOnly inputs 1 0 :=
  SchoofCounterSelectionWork.complete_cost p _ config.oddOnly inputs 1 0 1 (by decide)

end Cryptopals.SchoofCounterSelectedWork
