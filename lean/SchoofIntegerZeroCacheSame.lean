import SchoofIntegerZeroCacheMachine

set_option autoImplicit false

/-! Exact zero-test order of Python/C# same_point: both infinity tests
are evaluated before the short-circuit result, then x and (if x agrees) y. -/
namespace Cryptopals.SchoofIntegerZeroCacheSame

open SchoofIntegerZeroTest SchoofIntegerZeroCache
open SchoofIntegerZeroCacheRun SchoofIntegerZeroCacheMachine

inductive Stage
  | leftZ | rightAfterLeftZero | rightAfterLeftNonzero
  | crossX | crossY | done (result : Bool)
  deriving DecidableEq, Repr

def next (leftZ rightZ crossX crossY : Coordinate) :
    Stage → Option Coordinate
  | .leftZ => some leftZ
  | .rightAfterLeftZero => some rightZ
  | .rightAfterLeftNonzero => some rightZ
  | .crossX => some crossX
  | .crossY => some crossY
  | .done _ => none

def advance : Stage → Bool → Stage
  | .leftZ, true => .rightAfterLeftZero
  | .leftZ, false => .rightAfterLeftNonzero
  | .rightAfterLeftZero, bit => .done bit
  | .rightAfterLeftNonzero, true => .done false
  | .rightAfterLeftNonzero, false => .crossX
  | .crossX, true => .crossY
  | .crossX, false => .done false
  | .crossY, bit => .done bit
  | .done bit, _ => .done bit

def result : Stage → Bool
  | .done bit => bit
  | _ => false

noncomputable def cached (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (leftZ rightZ crossX crossY : Coordinate) :
    Except Coordinate (Stage × Cache p initial norm) :=
  runCachedMachine p initial norm (next leftZ rightZ crossX crossY)
    advance 4 .leftZ cache

noncomputable def stateless (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (leftZ rightZ crossX crossY : Coordinate) :
    Except Coordinate Stage :=
  runStatelessMachine p initial norm
    (next leftZ rightZ crossX crossY) advance 4 .leftZ

/-- The source's actual short-circuit Boolean return over four already
reified zero-test operands. -/
noncomputable def sourceSame (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (leftZ rightZ crossX crossY : Coordinate) :
    Except Coordinate Bool :=
  match statelessStep p initial norm leftZ with
  | .error failed => .error failed
  | .ok leftZero =>
      match statelessStep p initial norm rightZ with
      | .error failed => .error failed
      | .ok rightZero =>
          if leftZero || rightZero then .ok (leftZero && rightZero)
          else
            match statelessStep p initial norm crossX with
            | .error failed => .error failed
            | .ok sameX =>
                if !sameX then .ok false
                else statelessStep p initial norm crossY

theorem stateless_source_result (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (leftZ rightZ crossX crossY : Coordinate) :
    (stateless p initial norm leftZ rightZ crossX crossY).map result =
      sourceSame p initial norm leftZ rightZ crossX crossY := by
  cases leftCall : statelessStep p initial norm leftZ with
  | error failed =>
      simp [stateless, runStatelessMachine, next, sourceSame,
        leftCall, Except.map]
  | ok leftZero =>
      cases leftZero
      · cases rightCall : statelessStep p initial norm rightZ with
        | error failed =>
            simp [stateless, runStatelessMachine, next, advance,
              sourceSame, leftCall, rightCall, Except.map]
        | ok rightZero =>
            cases rightZero
            · cases xCall : statelessStep p initial norm crossX with
              | error failed =>
                  simp [stateless, runStatelessMachine, next, advance,
                    sourceSame, leftCall, rightCall, xCall, Except.map]
              | ok sameX =>
                  cases sameX
                  · simp [stateless, runStatelessMachine, next, advance,
                      sourceSame, leftCall, rightCall, xCall, result,
                      Except.map]
                  · cases yCall : statelessStep p initial norm crossY with
                    | error failed =>
                        simp [stateless, runStatelessMachine, next,
                          advance, sourceSame, leftCall, rightCall,
                          xCall, yCall, Except.map]
                    | ok sameY =>
                        cases sameY <;>
                          simp [stateless, runStatelessMachine, next,
                            advance, sourceSame, leftCall, rightCall,
                            xCall, yCall, result, Except.map]
            · simp [stateless, runStatelessMachine, next, advance,
                sourceSame, leftCall, rightCall, result, Except.map]
      · cases rightCall : statelessStep p initial norm rightZ with
        | error failed =>
            simp [stateless, runStatelessMachine, next, advance,
              sourceSame, leftCall, rightCall, Except.map]
        | ok rightZero =>
            cases rightZero <;>
              simp [stateless, runStatelessMachine, next, advance,
                sourceSame, leftCall, rightCall, result, Except.map]

theorem cached_erased (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (leftZ rightZ crossX crossY : Coordinate) :
    (cached p initial norm cache leftZ rightZ crossX crossY).map
      Prod.fst = stateless p initial norm leftZ rightZ crossX crossY :=
  runCachedMachine_erased p initial norm
    (next leftZ rightZ crossX crossY) advance 4 .leftZ cache

theorem cached_source_result (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (leftZ rightZ crossX crossY : Coordinate) :
    (cached p initial norm cache leftZ rightZ crossX crossY).map
      (fun returned => result returned.1) =
    sourceSame p initial norm leftZ rightZ crossX crossY := by
  calc
    (cached p initial norm cache leftZ rightZ crossX crossY).map
        (fun returned => result returned.1) =
      ((cached p initial norm cache leftZ rightZ crossX crossY).map
        Prod.fst).map result := by
          cases cached p initial norm cache leftZ rightZ crossX crossY <;>
            rfl
    _ = (stateless p initial norm leftZ rightZ crossX crossY).map
          result := by rw [cached_erased]
    _ = sourceSame p initial norm leftZ rightZ crossX crossY :=
          stateless_source_result p initial norm leftZ rightZ crossX crossY

theorem first_split_iff (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (leftZ rightZ crossX crossY failed : Coordinate) :
    cached p initial norm cache leftZ rightZ crossX crossY = .error failed ↔
      stateless p initial norm leftZ rightZ crossX crossY = .error failed :=
  SchoofIntegerZeroCacheMachine.first_split_iff p initial norm
    (next leftZ rightZ crossX crossY) advance 4 .leftZ cache failed

theorem first_split_is_tested_operand (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (leftZ rightZ crossX crossY failed : Coordinate)
    (returned : cached p initial norm cache
      leftZ rightZ crossX crossY = .error failed) :
    failed = leftZ ∨ failed = rightZ ∨
      failed = crossX ∨ failed = crossY := by
  obtain ⟨visited, operand⟩ := error_was_reached p initial norm
    (next leftZ rightZ crossX crossY) advance
    4 .leftZ cache failed returned
  cases visited <;> simp [next] at operand <;> aesop

end Cryptopals.SchoofIntegerZeroCacheSame
