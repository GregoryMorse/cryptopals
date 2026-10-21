import SchoofIntegerZeroCacheRun

set_option autoImplicit false

/-! A bounded zero-test machine whose next operand may depend on every
previous result. The cache changes only the internal path to a Boolean;
it cannot change the control state or the first failing operand. This is
the control-flow form needed by short-circuit Jacobian addition and
same-point comparison. -/
namespace Cryptopals.SchoofIntegerZeroCacheMachine

open SchoofIntBridge SchoofIntegerZeroTest
open SchoofIntegerZeroCache SchoofIntegerZeroCacheRun

noncomputable def runCachedMachine (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    {State : Type*} (next : State → Option Coordinate)
    (advance : State → Bool → State) :
    Nat → State → Cache p initial norm →
      Except Coordinate (State × Cache p initial norm)
  | 0, state, cache => .ok (state, cache)
  | fuel + 1, state, cache =>
      match next state with
      | none => .ok (state, cache)
      | some value =>
          match step p initial norm cache value with
          | .error failed => .error failed
          | .ok (bit, updated) =>
              runCachedMachine p initial norm next advance fuel
                (advance state bit) updated

noncomputable def runStatelessMachine (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    {State : Type*} (next : State → Option Coordinate)
    (advance : State → Bool → State) :
    Nat → State → Except Coordinate State
  | 0, state => .ok state
  | fuel + 1, state =>
      match next state with
      | none => .ok state
      | some value =>
          match statelessStep p initial norm value with
          | .error failed => .error failed
          | .ok bit =>
              runStatelessMachine p initial norm next advance fuel
                (advance state bit)

theorem runCachedMachine_erased (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    {State : Type*} (next : State → Option Coordinate)
    (advance : State → Bool → State)
    (fuel : Nat) (state : State) (cache : Cache p initial norm) :
    (runCachedMachine p initial norm next advance fuel state cache).map
      Prod.fst =
    runStatelessMachine p initial norm next advance fuel state := by
  induction fuel generalizing state cache with
  | zero => simp [runCachedMachine, runStatelessMachine, Except.map]
  | succ fuel ih =>
      cases operand : next state with
      | none =>
          simp [runCachedMachine, runStatelessMachine, operand, Except.map]
      | some value =>
          cases result : step p initial norm cache value with
          | error failed =>
              have erased := step_erased p initial norm cache value
              rw [result] at erased
              have stateless :
                  statelessStep p initial norm value = .error failed := by
                simpa [Except.map] using erased.symm
              simp [runCachedMachine, runStatelessMachine,
                operand, result, stateless, Except.map]
          | ok pair =>
              obtain ⟨bit, updated⟩ := pair
              have erased := step_erased p initial norm cache value
              rw [result] at erased
              have stateless :
                  statelessStep p initial norm value = .ok bit := by
                simpa [Except.map] using erased.symm
              simp only [runCachedMachine, runStatelessMachine,
                operand, result, stateless]
              exact ih (advance state bit) updated

/-- The bounded machine preserves the exact first operand that requests
    a component split, even when earlier zero-test results choose later
    operands. -/
theorem first_split_iff (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    {State : Type*} (next : State → Option Coordinate)
    (advance : State → Bool → State)
    (fuel : Nat) (state : State) (cache : Cache p initial norm)
    (failed : Coordinate) :
    runCachedMachine p initial norm next advance fuel state cache =
      .error failed ↔
    runStatelessMachine p initial norm next advance fuel state =
      .error failed := by
  have erased := runCachedMachine_erased p initial norm next advance
    fuel state cache
  cases result : runCachedMachine p initial norm next advance fuel state cache with
  | error first =>
      have stateless :
          runStatelessMachine p initial norm next advance fuel state =
            .error first := by
        simpa [result, Except.map] using erased.symm
      simp [stateless]
  | ok pair =>
      obtain ⟨answer, finalCache⟩ := pair
      simp [result, Except.map] at erased ⊢
      rw [← erased]
      simp

theorem error_was_reached (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    {State : Type*} (next : State → Option Coordinate)
    (advance : State → Bool → State)
    (fuel : Nat) (state : State) (cache : Cache p initial norm)
    (failed : Coordinate)
    (returned : runCachedMachine p initial norm next advance fuel
      state cache = .error failed) :
    ∃ visited : State, next visited = some failed := by
  induction fuel generalizing state cache with
  | zero => simp [runCachedMachine] at returned
  | succ fuel ih =>
      cases operand : next state with
      | none => simp [runCachedMachine, operand] at returned
      | some value =>
          cases result : step p initial norm cache value with
          | error split =>
              have same : split = failed := by
                simpa [runCachedMachine, operand, result] using returned
              have source := step_error_operand p initial norm cache value
                split result
              have equal : value = failed := source.symm.trans same
              exact ⟨state, by simpa [equal] using operand⟩
          | ok pair =>
              obtain ⟨bit, updated⟩ := pair
              have tail : runCachedMachine p initial norm next advance
                  fuel (advance state bit) updated = .error failed := by
                simpa [runCachedMachine, operand, result] using returned
              exact ih (advance state bit) updated tail

/-- A split retains the cache snapshot at the first failed call. This
    witness can feed the source's checked gcd/sign split selector. -/
theorem first_split_cache_witness (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    {State : Type*} (next : State → Option Coordinate)
    (advance : State → Bool → State)
    (fuel : Nat) (state : State) (cache : Cache p initial norm)
    (failed : Coordinate)
    (returned : runCachedMachine p initial norm next advance fuel
      state cache = .error failed) :
    ∃ visited : State, ∃ atFailure : Cache p initial norm,
      next visited = some failed ∧
      step p initial norm atFailure failed = .error failed := by
  induction fuel generalizing state cache with
  | zero => simp [runCachedMachine] at returned
  | succ fuel ih =>
      cases operand : next state with
      | none => simp [runCachedMachine, operand] at returned
      | some value =>
          cases result : step p initial norm cache value with
          | error split =>
              have same : split = failed := by
                simpa [runCachedMachine, operand, result] using returned
              have source := step_error_operand p initial norm cache
                value split result
              have equal : value = failed := source.symm.trans same
              refine ⟨state, cache, ?_, ?_⟩
              · simpa [equal] using operand
              · simpa [equal, same] using result
          | ok pair =>
              obtain ⟨bit, updated⟩ := pair
              have tail : runCachedMachine p initial norm next advance
                  fuel (advance state bit) updated = .error failed := by
                simpa [runCachedMachine, operand, result] using returned
              exact ih (advance state bit) updated tail

end Cryptopals.SchoofIntegerZeroCacheMachine
