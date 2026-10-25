import P256ScalarAlgebra

set_option autoImplicit false

/-! Source-shaped initial lookup, tested index loop and separate low
window. The final low step does not update the caller's zero variable. -/
namespace Cryptopals.P256ScalarSource

open P256CarryLimb P256ScalarAlgebra

structure State (V : Type*) where
  point : V
  zeroFlag : Nat

structure Cursor (V : Type*) where
  index : Nat
  state : State V

def initial {V : Type*} (ops : Ops V) (scalar : Words) : Cursor V :=
  let magnitude := (P256WindowBooth.booth (P256WindowWords.window scalar 254)).1
  ⟨254, ⟨ops.select magnitude, magnitude⟩⟩

def stepTrace {V : Type*} (ops : Ops V) (state : State V) (window : Nat) : Trace V :=
  let digit := P256WindowBooth.booth window
  calculate ops state.point digit.1 digit.2 state.zeroFlag

def step {V : Type*} (ops : Ops V) (state : State V) (window : Nat) (updateZero : Bool) : State V :=
  ⟨(stepTrace ops state window).output,
    if updateZero then Nat.lor state.zeroFlag (P256WindowBooth.booth window).1 else state.zeroFlag⟩

def loop {V : Type*} (ops : Ops V) (scalar : Words) : Nat → Cursor V → Cursor V
  | 0, cursor => cursor
  | fuel + 1, cursor =>
      if 4 < cursor.index then
        let index := cursor.index - 5
        loop ops scalar fuel ⟨index, step ops cursor.state (P256WindowWords.window scalar index) true⟩
      else cursor

def finish {V : Type*} (ops : Ops V) (scalar : Words) (cursor : Cursor V) : State V :=
  step ops cursor.state (P256WindowArithmetic.mask6 (P256WindowArithmetic.left scalar.w0 1)) false

def compute {V : Type*} (ops : Ops V) (scalar : Words) : State V :=
  finish ops scalar (loop ops scalar 50 (initial ops scalar))

def Related {V W : Type*} (R : V → W → Prop) (left : State V) (right : State W) : Prop :=
  R left.point right.point ∧ left.zeroFlag = right.zeroFlag

def CursorRel {V W : Type*} (R : V → W → Prop) (left : Cursor V) (right : Cursor W) : Prop :=
  left.index = right.index ∧ Related R left.state right.state

theorem initial_related {V W : Type*} (R : V → W → Prop) (left : Ops V) (right : Ops W)
    (laws : OpRel R left right) (scalar : Words) : CursorRel R (initial left scalar) (initial right scalar) :=
  ⟨rfl, laws.select _, rfl⟩

theorem step_related {V W : Type*} (R : V → W → Prop) (left : Ops V) (right : Ops W)
    (laws : OpRel R left right) (a : State V) (b : State W) (related : Related R a b) (window : Nat) (updateZero : Bool) :
    Related R (step left a window updateZero) (step right b window updateZero) := by
  have trace := calculate_related R left right laws a.point b.point related.1
    (P256WindowBooth.booth window).1 (P256WindowBooth.booth window).2 a.zeroFlag
  refine ⟨?_, ?_⟩
  · simpa only [step, stepTrace, related.2] using trace.output
  · simp only [step, related.2]

theorem loop_related {V W : Type*} (R : V → W → Prop) (left : Ops V) (right : Ops W)
    (laws : OpRel R left right) (scalar : Words) (fuel : Nat) (a : Cursor V) (b : Cursor W) (related : CursorRel R a b) :
    CursorRel R (loop left scalar fuel a) (loop right scalar fuel b) := by
  induction fuel generalizing a b with
  | zero => exact related
  | succ fuel ih =>
      simp only [loop, related.1]
      split_ifs
      · exact ih _ _ ⟨by simp only, step_related R left right laws a.state b.state related.2 _ true⟩
      · exact related

theorem complete_related {V W : Type*} (R : V → W → Prop) (left : Ops V) (right : Ops W)
    (laws : OpRel R left right) (scalar : Words) : Related R (compute left scalar) (compute right scalar) :=
  step_related R left right laws _ _
    (loop_related R left right laws scalar 50 _ _ (initial_related R left right laws scalar)).2 _ false

theorem loop_index {V : Type*} (ops : Ops V) (scalar : Words) (fuel : Nat) (cursor : Cursor V)
    (index : cursor.index = 5 * fuel + 4) : (loop ops scalar fuel cursor).index = 4 := by
  induction fuel generalizing cursor with
  | zero => exact index
  | succ fuel ih =>
      have running : 4 < cursor.index := by omega
      simp only [loop, running, ↓reduceIte]
      exact ih _ (by simp only; omega)

theorem complete_index {V : Type*} (ops : Ops V) (scalar : Words) : (loop ops scalar 50 (initial ops scalar)).index = 4 :=
  loop_index ops scalar 50 _ rfl

end Cryptopals.P256ScalarSource
