import SEAAtkinFrobeniusSeedWork

set_option autoImplicit false
set_option Elab.async false

/-! One actual mutable-cache bit step. Extending the cache is independent
of whether the bit is selected; its computed reciprocal state is passed
to the optional accumulator composition, then retained for later calls. -/
namespace Cryptopals.SEAAtkinFrobeniusStepWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork SchoofModularProductWork
open SEAAtkinFrobeniusSeedWork

def readCost (index count : Nat) : Nat := SchoofSchoolbookWork.charge index count+4
def controlBudget (cap : Nat) : Nat := (2*cap.size+1)^2+4

theorem read_cost (index count cap : Nat) (hi : index≤cap) (hc : count≤cap) : readCost index count≤controlBudget cap := by
  have paid := SchoofSubtractionRowWork.charge_of_sizes (index : Int) (count : Int) cap.size cap.size
    (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hi)
    (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hc)
  unfold readCost controlBudget
  simpa only [two_mul] using Nat.add_le_add_right paid 4

theorem last_bound (p width : Nat) (state : Runtime) (safe : BoundedRuntime p width state) :
    Bounded p.size width state.powers.getLast! := by
  have positive := safe.1
  have nonempty : state.powers≠[] := by intro empty; simp only [empty,List.length_nil] at positive; omega
  have member := List.getLast_mem nonempty
  have good := safe.2.1 _ member
  simpa only [List.getLast!_eq_getLast?_getD,List.getLast?_eq_some_getLast nonempty,Option.getD_some] using good

theorem index_bound (p width : Nat) (state : Runtime) (safe : BoundedRuntime p width state) (bit : Nat)
    (within : bit<state.powers.length) : Bounded p.size width state.powers[bit]! := by
  have good := safe.2.1 _ (List.getElem_mem within)
  simpa only [List.getElem!_eq_getElem?_getD,List.getElem?_eq_getElem within,Option.getD_some] using good

def composeBudget (host : Bool) (p width : Nat) : Nat := SEAAtkinComposeWork.budget host p.size width width width

theorem compose_closed (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (value coefficients : List Int)
    (hv : Bounded p.size input.initial.length value) (hc : Bounded p.size input.initial.length coefficients)
    (cache : Cache) (safe : StateBound p input.initial.length cache) :
    Bounded p.size input.initial.length (SEAAtkinComposeWork.compute host p input.initial value coefficients cache).value ∧
      StateBound p input.initial.length (SEAAtkinComposeWork.compute host p input.initial value coefficients cache).state ∧
        (SEAAtkinComposeWork.compute host p input.initial value coefficients cache).cost≤composeBudget host p input.initial.length := by
  have actual := SEAAtkinComposeWork.closed host p p.size input.initial.length (Nat.lt_size_self p) input.initial value coefficients
    input.canonical (Nat.le_refl _) (by have := input.large; omega) hv hc.2 cache safe
  have enlarged := SEAAtkinComposeWork.budget_count_mono host p.size input.initial.length input.initial.length
    coefficients.length input.initial.length hc.1
  exact ⟨actual.1,actual.2.1,actual.2.2.trans enlarged⟩

structure Growth where
  state : Runtime
  cost : Nat

noncomputable def grow (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (state : Runtime) : Growth :=
  let composed := SEAAtkinComposeWork.compute host p input.initial state.powers.getLast! state.powers.getLast! state.cache
  ⟨⟨state.powers++[composed.value],composed.state⟩,
    composed.cost+2*readCost state.powers.length 0+state.powers.length+9⟩

def growthBudget (host : Bool) (p width cap : Nat) : Nat := composeBudget host p width+2*controlBudget cap+cap+9

theorem grow_length (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (state : Runtime) :
    (grow host p input state).state.powers.length=state.powers.length+1 := by simp [grow]

theorem grow_safe (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (state : Runtime)
    (safe : BoundedRuntime p input.initial.length state) : BoundedRuntime p input.initial.length (grow host p input state).state := by
  have composed := compose_closed host p input state.powers.getLast! state.powers.getLast!
    (last_bound p _ state safe) (last_bound p _ state safe) state.cache safe.2.2
  refine ⟨by rw [grow_length]; omega,?_,composed.2.1⟩
  intro values member
  rcases List.mem_append.mp member with previous | last
  · exact safe.2.1 values previous
  · have same := List.mem_singleton.mp last
    subst values
    exact composed.1

theorem grow_cost (host : Bool) (p cap : Nat) [Fact (Nat.Prime p)] (input : Input p) (state : Runtime)
    (safe : BoundedRuntime p input.initial.length state) (length : state.powers.length≤cap) :
    (grow host p input state).cost≤growthBudget host p input.initial.length cap := by
  have composed := (compose_closed host p input state.powers.getLast! state.powers.getLast!
    (last_bound p _ state safe) (last_bound p _ state safe) state.cache safe.2.2).2.2
  have reads := read_cost state.powers.length 0 cap length (Nat.zero_le _)
  change _+2*readCost state.powers.length 0+state.powers.length+9≤_
  unfold growthBudget
  omega

structure Report where
  state : Runtime
  value : List Int
  cost : Nat
  extensions : Nat

noncomputable def step (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (bit : Nat) (selected : Bool)
    (accumulator : List Int) (state : Runtime) : Report :=
  let after := if bit=state.powers.length then grow host p input state else ⟨state,0⟩
  let extensions := if bit=state.powers.length then 1 else 0
  if selected then
    let composed := SEAAtkinComposeWork.compute host p input.initial after.state.powers[bit]! accumulator after.state.cache
    ⟨⟨after.state.powers,composed.state⟩,composed.value,
      after.cost+readCost bit after.state.powers.length+composed.cost+readCost bit state.powers.length+4,extensions⟩
  else ⟨after.state,accumulator,after.cost+readCost bit state.powers.length+4,extensions⟩

def selectionBudget (host : Bool) (p width cap : Nat) : Nat := controlBudget cap+composeBudget host p width

theorem length_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (bit : Nat) (selected : Bool)
    (accumulator : List Int) (state : Runtime) :
    (step host p input bit selected accumulator state).state.powers.length=
      state.powers.length+(step host p input bit selected accumulator state).extensions := by
  unfold step
  dsimp only
  split_ifs <;> simp only [grow_length,Nat.add_zero]

theorem extensions_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (bit : Nat) (selected : Bool)
    (accumulator : List Int) (state : Runtime) :
    (step host p input bit selected accumulator state).extensions=(if bit=state.powers.length then 1 else 0) := by
  unfold step
  dsimp only
  split_ifs <;> rfl

end Cryptopals.SEAAtkinFrobeniusStepWork
