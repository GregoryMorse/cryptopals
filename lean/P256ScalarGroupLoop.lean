import P256ScalarStepDomain

set_option autoImplicit false

/-! A recursive local-domain checker follows the reached source states.
The group refinement uses only those computed checks, never a proposed
final answer or an unconditional full-adder law. -/
namespace Cryptopals.P256ScalarGroupLoop

open P256PointAlgebra (Point)
open P256ScalarSource P256ScalarGroupPrimitives P256CarryFault

def stepCheck (table : List (Point Nat)) (state : State (Point Nat)) (window : Nat) : Bool :=
  let digit := P256WindowBooth.booth window
  P256ScalarStepDomain.check table state.point digit.1 digit.2 state.zeroFlag

def loopCheck (table : List (Point Nat)) (scalar : P256CarryLimb.Words) : Nat → Cursor (Point Nat) → Bool
  | 0, _ => true
  | fuel + 1, cursor =>
      if 4 < cursor.index then
        let index := cursor.index - 5
        let window := P256WindowWords.window scalar index
        stepCheck table cursor.state window &&
          loopCheck table scalar fuel ⟨index, step (P256ScalarRaw.integers table) cursor.state window true⟩
      else true

def sourceCheck (table : List (Point Nat)) (scalar : P256CarryLimb.Words) : Bool :=
  let start := initial (P256ScalarRaw.integers table) scalar
  let after := loop (P256ScalarRaw.integers table) scalar 50 start
  loopCheck table scalar 50 start &&
    stepCheck table after.state (P256WindowArithmetic.mask6 (P256WindowArithmetic.left scalar.w0 1))

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

theorem step_group (b : F) (table : List (Point Nat))
    (tableBound : ∀ value ∈ table, P256TableRaw.IntegerBound value)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (lookup : ∀ magnitude ≤ 16, Rep b (P256ScalarSelection.rawSelect table magnitude) ((magnitude : Int) • P))
    (left : State (Point Nat)) (right : State (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound left.point) (related : Related (Rep b) left right)
    (window : Nat) (windowBound : window < 64) (updateZero : Bool)
    (checked : stepCheck table left window = true) :
    Related (Rep b) (step (P256ScalarRaw.integers table) left window updateZero)
      (step (P256ScalarAbstractGroup.ops P) right window updateZero) := by
  refine ⟨?_, ?_⟩
  · dsimp only [step, stepTrace]
    rw [P256ScalarAbstractGroup.trace_output]
    have result := P256ScalarStepDomain.output_group b table tableBound left.point right.point
      (((P256WindowBooth.booth window).1 : Int) • P) within
      (P256WindowBooth.booth window).1 (P256WindowBooth.booth window).2 left.zeroFlag checked related.1
      (lookup _ (P256WindowBooth.booth_bounds window windowBound).1)
    simpa only [related.2] using result
  · simp only [step, related.2]

theorem step_bound (table : List (Point Nat)) (tableBound : ∀ value ∈ table, P256TableRaw.IntegerBound value)
    (state : State (Point Nat)) (within : P256TableRaw.IntegerBound state.point) (window : Nat) (updateZero : Bool) :
    P256TableRaw.IntegerBound (step (P256ScalarRaw.integers table) state window updateZero).point :=
  (P256ScalarIntegerBounds.trace_bounds table tableBound state.point within
    (P256WindowBooth.booth window).1 (P256WindowBooth.booth window).2 state.zeroFlag).output.2

theorem loop_group (b : F) (table : List (Point Nat))
    (tableBound : ∀ value ∈ table, P256TableRaw.IntegerBound value)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (lookup : ∀ magnitude ≤ 16, Rep b (P256ScalarSelection.rawSelect table magnitude) ((magnitude : Int) • P))
    (scalar : P256CarryLimb.Words) (fuel : Nat) (left : Cursor (Point Nat))
    (right : Cursor (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound left.state.point) (related : CursorRel (Rep b) left right)
    (checked : loopCheck table scalar fuel left = true) :
    CursorRel (Rep b) (loop (P256ScalarRaw.integers table) scalar fuel left)
      (loop (P256ScalarAbstractGroup.ops P) scalar fuel right) := by
  induction fuel generalizing left right with
  | zero => exact related
  | succ fuel ih =>
      by_cases running : 4 < left.index
      · simp only [loopCheck, running, ↓reduceIte, Bool.and_eq_true] at checked
        have rightRunning : 4 < right.index := by rw [← related.1]; exact running
        rw [loop, ite_eq_left running, loop, ite_eq_left rightRunning]
        apply ih _ _ (step_bound table tableBound left.state within _ true) _ checked.2
        refine ⟨by simp only [related.1], ?_⟩
        rw [← related.1]
        exact step_group b table tableBound P lookup left.state right.state within related.2 _
          (P256ScalarFlags.source_window_bound scalar _) true checked.1
      · have rightStopped : ¬ 4 < right.index := by rw [← related.1]; exact running
        simpa only [loop, running, rightStopped, ↓reduceIte] using related

theorem complete_group (b : F) (table : List (Point Nat))
    (tableBound : ∀ value ∈ table, P256TableRaw.IntegerBound value)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (lookup : ∀ magnitude ≤ 16, Rep b (P256ScalarSelection.rawSelect table magnitude) ((magnitude : Int) • P))
    (scalar : P256CarryLimb.Words) (within : P256CarryLimb.bounded scalar)
    (checked : sourceCheck table scalar = true) :
    Rep b (P256ScalarSource.compute (P256ScalarRaw.integers table) scalar).point
      ((P256CarryLimb.pack scalar : Int) • P) := by
  simp only [sourceCheck, Bool.and_eq_true] at checked
  have startBound := P256ScalarIntegerBounds.selection_bound table tableBound
    (P256WindowBooth.booth (P256WindowWords.window scalar 254)).1
  have startRep : CursorRel (Rep b) (initial (P256ScalarRaw.integers table) scalar)
      (initial (P256ScalarAbstractGroup.ops P) scalar) :=
    ⟨rfl, lookup _ (P256ScalarFlags.source_digit_bounds scalar 254).1, rfl⟩
  have after := loop_group b table tableBound P lookup scalar 50 _ _ startBound startRep checked.1
  have afterBound := P256ScalarSource.loop_related _ _ _ (P256ScalarIntegerBounds.operations_closed table tableBound)
    scalar 50 (initial (P256ScalarRaw.integers table) scalar) (initial (P256ScalarRaw.integers table) scalar)
    ⟨rfl, ⟨rfl, startBound⟩, rfl⟩
  have result := step_group b table tableBound P lookup _ _ afterBound.2.1.2 after.2
    (P256WindowArithmetic.mask6 (P256WindowArithmetic.left scalar.w0 1)) (P256WindowArithmetic.mask_bound _) false checked.2
  have represented := result.1
  change Rep b (compute (P256ScalarRaw.integers table) scalar).point
    (compute (P256ScalarAbstractGroup.ops P) scalar).point at represented
  rw [P256ScalarAbstractGroup.complete_group P scalar within] at represented
  exact represented

end Cryptopals.P256ScalarGroupLoop
