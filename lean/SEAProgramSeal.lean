import SEAStateResult

set_option autoImplicit false

/-! Proof-erased carriers for already proved arithmetic domains. Constraining
an action adds neither a runtime acceptance guard nor arithmetic work; it
packages the output and retained state invariants already derived by its
boundedness theorem. This also preserves the actual state of a failed call. -/
namespace Cryptopals.SEAProgramSeal

open SEAStateResult

def constrain {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (price : Nat) (action : Action T S) (safe : Bounded valid invariant price action) :
    Action {value : T // valid value} {state : S // invariant state} := fun state =>
  let result := action state.val
  let closed := safe.2 state.val state.property
  ⟨(match found : result.value with
    | none => none
    | some value => some ⟨value,closed.2 value found⟩),
    ⟨result.state,closed.1⟩,result.cost⟩

theorem value_projection {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (price : Nat) (action : Action T S) (safe : Bounded valid invariant price action)
    (state : {state : S // invariant state}) :
    ((constrain valid invariant price action safe state).value.map Subtype.val)=(action state.val).value := by
  unfold constrain
  dsimp only
  split <;> simp_all

theorem state_projection {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (price : Nat) (action : Action T S) (safe : Bounded valid invariant price action)
    (state : {state : S // invariant state}) :
    (constrain valid invariant price action safe state).state.val=(action state.val).state := rfl

theorem cost_exact {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (price : Nat) (action : Action T S) (safe : Bounded valid invariant price action)
    (state : {state : S // invariant state}) :
    (constrain valid invariant price action safe state).cost=(action state.val).cost := rfl

theorem bounded {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (price : Nat) (action : Action T S) (safe : Bounded valid invariant price action) :
    Bounded (fun _ => True) (fun _ => True) price (constrain valid invariant price action safe) :=
  ⟨fun state _ => safe.1 state.val state.property,fun _ _ => ⟨True.intro,fun _ _ => True.intro⟩⟩

theorem returned_projection {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (price : Nat) (action : Action T S) (safe : Bounded valid invariant price action)
    (state : {state : S // invariant state}) (answer : {value : T // valid value})
    (returned : (constrain valid invariant price action safe state).value=some answer) :
    (action state.val).value=some answer.val := by
  rw [← value_projection valid invariant price action safe state,returned]
  rfl

theorem failed_projection {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (price : Nat) (action : Action T S) (safe : Bounded valid invariant price action)
    (state : {state : S // invariant state}) (failed : (action state.val).value=none) :
    (constrain valid invariant price action safe state).value=none := by
  have mapped := value_projection valid invariant price action safe state
  rw [failed] at mapped
  exact Option.map_eq_none_iff.mp mapped

theorem total {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (price : Nat) (action : Action T S) (safe : Bounded valid invariant price action)
    (always : Total invariant action) : Total (fun _ => True) (constrain valid invariant price action safe) := by
  intro state _
  obtain ⟨value,returned⟩ := always state.val state.property
  have mapped := value_projection valid invariant price action safe state
  rw [returned] at mapped
  cases found : (constrain valid invariant price action safe state).value with
  | none => rw [found] at mapped; contradiction
  | some answer => exact ⟨answer,rfl⟩

end Cryptopals.SEAProgramSeal
