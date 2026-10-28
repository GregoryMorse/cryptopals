import SEAWorkResult
import SchoofBinaryPowerWork

set_option autoImplicit false

/-! Once-only stateful arithmetic. Failure retains both attempted work
and the actual last cache. This is a mathematical action model, with the
same bind administration as SEAWorkResult. -/
namespace Cryptopals.SEAStateResult

abbrev Action (T S : Type) := S → SchoofBinaryPowerWork.Step (Option T) S

def pure {T S : Type} (value : T) : Action T S := fun state => ⟨some value,state,0⟩

def bind {T U S : Type} (first : Action T S) (next : T → Action U S) : Action U S :=
  fun state =>
    let before := first state
    match before.value with
    | none => ⟨none,before.state,before.cost+1⟩
    | some value =>
        let after := next value before.state
        ⟨after.value,after.state,before.cost+after.cost+1⟩

def Ensures {T S : Type} (valid : T → Prop) (invariant : S → Prop) (action : Action T S) : Prop :=
  ∀ state, invariant state → invariant (action state).state ∧
    ∀ value, (action state).value=some value → valid value

def Bounded {T S : Type} (valid : T → Prop) (invariant : S → Prop) (budget : Nat)
    (action : Action T S) : Prop :=
  (∀ state, invariant state → (action state).cost ≤ budget) ∧ Ensures valid invariant action

def Total {T S : Type} (invariant : S → Prop) (action : Action T S) : Prop :=
  ∀ state, invariant state → ∃ value, (action state).value=some value

theorem pure_bounded {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (value : T) (good : valid value) : Bounded valid invariant 0 (pure value) := by
  refine ⟨fun _ _ => Nat.le_refl _,fun state hs => ⟨hs,?_⟩⟩
  intro result returned
  exact Option.some.inj returned ▸ good

theorem pure_total {T S : Type} (invariant : S → Prop) (value : T) :
    Total invariant (pure value) := fun _ _ => ⟨value,rfl⟩

theorem bind_bounded {T U S : Type} (source : T → Prop) (target : U → Prop)
    (invariant : S → Prop) (firstBudget lastBudget : Nat)
    (first : Action T S) (next : T → Action U S)
    (initial : Bounded source invariant firstBudget first)
    (later : ∀ value, source value → Bounded target invariant lastBudget (next value)) :
    Bounded target invariant (firstBudget+lastBudget+1) (bind first next) := by
  constructor
  · intro state hs
    have cost := initial.1 state hs
    have safe := initial.2 state hs
    unfold bind
    dsimp only
    cases found : (first state).value with
    | none => dsimp only; omega
    | some value =>
        have last := (later value (safe.2 value found)).1 _ safe.1
        dsimp only
        omega
  · intro state hs
    have safe := initial.2 state hs
    unfold bind
    dsimp only
    cases found : (first state).value with
    | none => exact ⟨safe.1,by intro value returned; contradiction⟩
    | some value => exact (later value (safe.2 value found)).2 _ safe.1

theorem bounded_mono {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (small large : Nat) (action : Action T S) (bounded : Bounded valid invariant small action)
    (within : small ≤ large) : Bounded valid invariant large action :=
  ⟨fun state hs => (bounded.1 state hs).trans within,bounded.2⟩

theorem bind_total {T U S : Type} (valid : T → Prop) (invariant : S → Prop)
    (first : Action T S) (next : T → Action U S)
    (safe : Ensures valid invariant first) (initial : Total invariant first)
    (later : ∀ value, valid value → Total invariant (next value)) : Total invariant (bind first next) := by
  intro state hs
  obtain ⟨value,found⟩ := initial state hs
  have before := safe state hs
  obtain ⟨answer,returned⟩ := later value (before.2 value found) _ before.1
  exact ⟨answer,by simp only [bind,found,returned]⟩

theorem returned_bind {T U S : Type} (first : Action T S) (next : T → Action U S)
    (state : S) (answer : U) (returned : (bind first next state).value=some answer) :
    ∃ value, (first state).value=some value ∧ (next value (first state).state).value=some answer := by
  unfold bind at returned
  dsimp only at returned
  cases found : (first state).value with
  | none => simp only [found] at returned; contradiction
  | some value => exact ⟨value,rfl,by simpa only [found] using returned⟩

theorem failed_bind {T U S : Type} (first : Action T S) (next : T → Action U S)
    (state : S) (failed : (first state).value=none) :
    bind first next state=⟨none,(first state).state,(first state).cost+1⟩ := by
  simp only [bind,failed]

theorem bind_keeps_work {T U S : Type} (first : Action T S) (next : T → Action U S) (state : S) :
    (first state).cost < (bind first next state).cost := by
  unfold bind
  dsimp only
  cases (first state).value <;> dsimp only <;> omega

theorem ensures_strengthen {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (action : Action T S) (safe : Ensures valid invariant action) (extra : T → Prop)
    (law : ∀ state, invariant state → ∀ value, (action state).value=some value → extra value) :
    Ensures (fun value => valid value ∧ extra value) invariant action :=
  fun state hs => ⟨(safe state hs).1,fun value returned =>
    ⟨(safe state hs).2 value returned,law state hs value returned⟩⟩

theorem bind_ensures {T U S : Type} (source : T → Prop) (target : U → Prop)
    (invariant : S → Prop) (first : Action T S) (next : T → Action U S)
    (initial : Ensures source invariant first)
    (later : ∀ value, source value → Ensures target invariant (next value)) :
    Ensures target invariant (bind first next) := by
  intro state hs
  have safe := initial state hs
  unfold bind
  dsimp only
  cases found : (first state).value with
  | none => exact ⟨safe.1,by intro value returned; contradiction⟩
  | some value => exact later value (safe.2 value found) _ safe.1

def lift {T : Type} (result : SEAWorkResult.Result T) : Action T Unit :=
  fun state => ⟨result.value,state,result.work⟩

theorem lift_bounded {T : Type} (valid : T → Prop) (budget : Nat)
    (result : SEAWorkResult.Result T) (safe : SEAWorkResult.Bounded valid budget result) :
    Bounded valid (fun _ : Unit => True) budget (lift result) :=
  ⟨fun _ _ => safe.1,fun _ _ => ⟨True.intro,safe.2⟩⟩

end Cryptopals.SEAStateResult
