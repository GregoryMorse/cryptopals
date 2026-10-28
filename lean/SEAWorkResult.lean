import SEAFieldScalarWork

set_option autoImplicit false

/-! Once-only sequential arithmetic with retained failed work. Binding
passes the computed value, so cached values are never re-evaluated. -/
namespace Cryptopals.SEAWorkResult

structure Result (T : Type*) where
  value : Option T
  work : Nat

def pure {T : Type*} (value : T) : Result T := ⟨some value,0⟩

def bind {T U : Type*} (first : Result T) (next : T → Result U) : Result U :=
  match first.value with
  | none => ⟨none,first.work+1⟩
  | some value =>
      let last := next value
      ⟨last.value,first.work+last.work+1⟩

def Bounded {T : Type*} (valid : T → Prop) (budget : Nat) (result : Result T) : Prop :=
  result.work ≤ budget ∧ ∀ value, result.value=some value → valid value

theorem pure_bounded {T : Type*} (valid : T → Prop) (value : T) (good : valid value) :
    Bounded valid 0 (pure value) := by
  refine ⟨Nat.le_refl _,?_⟩
  intro result returned
  exact Option.some.inj returned ▸ good

theorem bind_bounded {T U : Type*} (source : T → Prop) (target : U → Prop)
    (firstBudget lastBudget : Nat) (first : Result T) (next : T → Result U)
    (initial : Bounded source firstBudget first)
    (later : ∀ value, source value → Bounded target lastBudget (next value)) :
    Bounded target (firstBudget+lastBudget+1) (bind first next) := by
  have initialCost := initial.1
  unfold bind
  split
  · exact ⟨by dsimp only; omega,by intro value returned; contradiction⟩
  next value returned =>
    have last := later value (initial.2 value returned)
    have lastCost := last.1
    exact ⟨by dsimp only; omega,last.2⟩

theorem bounded_mono {T : Type*} (valid : T → Prop) (small large : Nat)
    (result : Result T) (bounded : Bounded valid small result) (within : small ≤ large) :
    Bounded valid large result := ⟨bounded.1.trans within,bounded.2⟩

theorem bind_failure {T U : Type*} (first : Result T) (next : T → Result U)
    (failed : first.value=none) : bind first next=⟨none,first.work+1⟩ := by
  simp only [bind,failed]

theorem bind_success {T U : Type*} (first : Result T) (next : T → Result U)
    (value : T) (returned : first.value=some value) :
    bind first next=⟨(next value).value,first.work+(next value).work+1⟩ := by
  simp only [bind,returned]

theorem returned_bind {T U : Type*} (first : Result T) (next : T → Result U)
    (result : U) (returned : (bind first next).value=some result) :
    ∃ value, first.value=some value ∧ (next value).value=some result := by
  unfold bind at returned
  split at returned
  · contradiction
  next value found => exact ⟨value,found,returned⟩

theorem bind_keeps_work {T U : Type*} (first : Result T) (next : T → Result U) :
    first.work < (bind first next).work := by
  unfold bind
  split <;> dsimp only <;> omega

theorem bind_value_map {T U V W : Type*} (left : Result T) (right : Result U)
    (f : T → Result V) (g : U → Result W) (inputMap : T → U) (outputMap : V → W)
    (initial : left.value.map inputMap=right.value)
    (later : ∀ value, (f value).value.map outputMap=(g (inputMap value)).value) :
    (bind left f).value.map outputMap=(bind right g).value := by
  unfold bind
  cases found : left.value with
  | none => simp only [found,Option.map_none] at initial; simp only [← initial,Option.map_none]
  | some value =>
      simp only [found,Option.map_some] at initial
      simp only [← initial]
      exact later value

end Cryptopals.SEAWorkResult
