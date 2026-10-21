import SchoofIntegerZeroCacheMachine

set_option autoImplicit false

/-! Exact zero-test order of the Python and C# torsion-component adder.
The doubling branch calls the left z test a second time before testing y.
The machine deliberately retains that repeated call. -/
namespace Cryptopals.SchoofIntegerZeroCacheAdd

open SchoofIntegerZeroTest SchoofIntegerZeroCache
open SchoofIntegerZeroCacheMachine
open SchoofIntegerZeroCacheRun

inductive Stage
  | leftZ | rightZ | crossX | crossY | doubleZ | doubleY | done
  deriving DecidableEq, Repr

def next (leftZ rightZ crossX crossY leftY : Coordinate) :
    Stage → Option Coordinate
  | .leftZ => some leftZ
  | .rightZ => some rightZ
  | .crossX => some crossX
  | .crossY => some crossY
  | .doubleZ => some leftZ
  | .doubleY => some leftY
  | .done => none

def advance : Stage → Bool → Stage
  | .leftZ, true => .done
  | .leftZ, false => .rightZ
  | .rightZ, true => .done
  | .rightZ, false => .crossX
  | .crossX, true => .crossY
  | .crossX, false => .done
  | .crossY, true => .doubleZ
  | .crossY, false => .done
  | .doubleZ, true => .done
  | .doubleZ, false => .doubleY
  | .doubleY, _ => .done
  | .done, _ => .done

noncomputable def cached (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (leftZ rightZ crossX crossY leftY : Coordinate) :
    Except Coordinate (Stage × Cache p initial norm) :=
  runCachedMachine p initial norm (next leftZ rightZ crossX crossY leftY)
    advance 6 .leftZ cache

noncomputable def stateless (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (leftZ rightZ crossX crossY leftY : Coordinate) :
    Except Coordinate Stage :=
  runStatelessMachine p initial norm
    (next leftZ rightZ crossX crossY leftY) advance 6 .leftZ

theorem cached_erased (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (leftZ rightZ crossX crossY leftY : Coordinate) :
    (cached p initial norm cache leftZ rightZ crossX crossY leftY).map
      Prod.fst =
    stateless p initial norm leftZ rightZ crossX crossY leftY :=
  runCachedMachine_erased p initial norm
    (next leftZ rightZ crossX crossY leftY) advance 6 .leftZ cache

theorem first_split_iff (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (leftZ rightZ crossX crossY leftY failed : Coordinate) :
    cached p initial norm cache leftZ rightZ crossX crossY leftY =
      .error failed ↔
    stateless p initial norm leftZ rightZ crossX crossY leftY =
      .error failed :=
  SchoofIntegerZeroCacheMachine.first_split_iff p initial norm
    (next leftZ rightZ crossX crossY leftY) advance 6 .leftZ cache failed

theorem first_split_is_tested_operand (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (leftZ rightZ crossX crossY leftY failed : Coordinate)
    (returned : cached p initial norm cache
      leftZ rightZ crossX crossY leftY = .error failed) :
    failed = leftZ ∨ failed = rightZ ∨ failed = crossX ∨
      failed = crossY ∨ failed = leftY := by
  obtain ⟨visited, operand⟩ := error_was_reached p initial norm
    (next leftZ rightZ crossX crossY leftY) advance
    6 .leftZ cache failed returned
  cases visited <;> simp [next] at operand <;> aesop

theorem doubling_retests_left_z (leftZ rightZ crossX crossY leftY : Coordinate) :
    next leftZ rightZ crossX crossY leftY .doubleZ = some leftZ := rfl

inductive StatelessTrace (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (leftZ rightZ crossX crossY leftY : Coordinate) : Prop where
  | left
      (h : statelessStep p initial norm leftZ = .ok true) :
      StatelessTrace p initial norm leftZ rightZ crossX crossY leftY
  | right
      (left : statelessStep p initial norm leftZ = .ok false)
      (right : statelessStep p initial norm rightZ = .ok true) :
      StatelessTrace p initial norm leftZ rightZ crossX crossY leftY
  | distinct
      (left : statelessStep p initial norm leftZ = .ok false)
      (right : statelessStep p initial norm rightZ = .ok false)
      (cross : statelessStep p initial norm crossX = .ok false) :
      StatelessTrace p initial norm leftZ rightZ crossX crossY leftY
  | opposite
      (left : statelessStep p initial norm leftZ = .ok false)
      (right : statelessStep p initial norm rightZ = .ok false)
      (cross : statelessStep p initial norm crossX = .ok true)
      (vertical : statelessStep p initial norm crossY = .ok false) :
      StatelessTrace p initial norm leftZ rightZ crossX crossY leftY
  | doubling (bit : Bool)
      (left : statelessStep p initial norm leftZ = .ok false)
      (right : statelessStep p initial norm rightZ = .ok false)
      (cross : statelessStep p initial norm crossX = .ok true)
      (vertical : statelessStep p initial norm crossY = .ok true)
      (y : statelessStep p initial norm leftY = .ok bit) :
      StatelessTrace p initial norm leftZ rightZ crossX crossY leftY

theorem stateless_success_trace (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (leftZ rightZ crossX crossY leftY : Coordinate) (stage : Stage)
    (returned : stateless p initial norm leftZ rightZ crossX crossY leftY =
      .ok stage) :
    StatelessTrace p initial norm leftZ rightZ crossX crossY leftY := by
  cases first : statelessStep p initial norm leftZ with
  | error failed =>
      simp [stateless, runStatelessMachine, next, first] at returned
  | ok firstBit =>
      cases firstBit with
      | true => exact .left first
      | false =>
          cases second : statelessStep p initial norm rightZ with
          | error failed =>
              simp [stateless, runStatelessMachine, next, advance,
                first, second] at returned
          | ok secondBit =>
              cases secondBit with
              | true => exact .right first second
              | false =>
                  cases horizontal : statelessStep p initial norm crossX with
                  | error failed =>
                      simp [stateless, runStatelessMachine, next, advance,
                        first, second, horizontal] at returned
                  | ok horizontalBit =>
                      cases horizontalBit with
                      | false => exact .distinct first second horizontal
                      | true =>
                          cases vertical : statelessStep p initial norm crossY with
                          | error failed =>
                              simp [stateless, runStatelessMachine, next,
                                advance, first, second, horizontal,
                                vertical] at returned
                          | ok verticalBit =>
                              cases verticalBit with
                              | false =>
                                  exact .opposite first second horizontal
                                    vertical
                              | true =>
                                  cases y : statelessStep p initial norm leftY with
                                  | error failed =>
                                      simp [stateless, runStatelessMachine,
                                        next, advance, first, second,
                                        horizontal, vertical, y] at returned
                                  | ok bit =>
                                      exact .doubling bit first second
                                        horizontal vertical y

end Cryptopals.SchoofIntegerZeroCacheAdd
