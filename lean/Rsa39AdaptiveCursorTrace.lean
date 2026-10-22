import Rsa39SourceCursor
import Rsa39FreshOffset

/-!
A deterministic controller can choose each bounded sampler call from the
previous results. This generic interpreter proves that the next call's
starting offset and parameters depend only on bytes consumed before it.
The Challenge 39 candidate, witness, pair and recheck controller is a
source-specific instantiation still to be supplied.
-/

namespace Cryptopals.Rsa39AdaptiveCursorTrace

open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39FreshOffset
open MeasureTheory

structure CallSpec where
  bound : Nat
  width : Nat
deriving DecidableEq

structure RunState where
  answers : List (Option Nat)
  cursor : Nat
deriving DecidableEq

def advance (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (state : RunState) : RunState :=
  match choose state with
  | none => state
  | some spec =>
      let result := sampleLoop spec.bound spec.width bytes 256 state.cursor
      ⟨state.answers ++ [result.1], result.2⟩

def stateAt (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) : Nat → RunState → RunState
  | 0, start => start
  | steps + 1, start =>
      advance choose bytes (stateAt choose bytes steps start)

def nextCall (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (steps : Nat)
    (start : RunState) : Option (Nat × CallSpec) :=
  (choose (stateAt choose bytes steps start)).map
    (fun spec => ((stateAt choose bytes steps start).cursor, spec))

theorem advance_cursor_le (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (state : RunState) :
    state.cursor ≤ (advance choose bytes state).cursor := by
  unfold advance
  split
  · exact Nat.le_refl _
  · exact (sampleLoop_cursor_bounds _ _ 256 state.cursor bytes).1

theorem advance_causal (choose : RunState → Option CallSpec)
    (first second : Nat → Fin 256) (state : RunState)
    (hPrefix : ∀ index < (advance choose first state).cursor,
      first index = second index) :
    advance choose first state = advance choose second state := by
  cases hChoice : choose state with
  | none => simp [advance, hChoice]
  | some spec =>
      have hFinal : (advance choose first state).cursor =
          (sampleLoop spec.bound spec.width first 256 state.cursor).2 := by
        simp [advance, hChoice]
      have hSame := sampleLoop_congr_consumed
        spec.bound spec.width 256 state.cursor first second (by
          intro index hIndex
          apply hPrefix index
          rw [hFinal]
          exact hIndex)
      simp [advance, hChoice, hSame]

theorem stateAt_cursor_le (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (steps : Nat) (start : RunState) :
    start.cursor ≤ (stateAt choose bytes steps start).cursor := by
  induction steps with
  | zero => exact Nat.le_refl _
  | succ steps ih =>
      exact ih.trans (advance_cursor_le choose bytes
        (stateAt choose bytes steps start))

/-- The whole state after `steps` adaptive calls is a function only of
the bytes before its own cursor, even with early returns and aborts. -/
theorem stateAt_causal (choose : RunState → Option CallSpec)
    (first second : Nat → Fin 256) (steps : Nat) (start : RunState)
    (hPrefix : ∀ index < (stateAt choose first steps start).cursor,
      first index = second index) :
    stateAt choose first steps start =
      stateAt choose second steps start := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      let previous := stateAt choose first steps start
      have hBefore : previous.cursor ≤
          (stateAt choose first (steps + 1) start).cursor :=
        advance_cursor_le choose first previous
      have hPrevious := ih (by
        intro index hIndex
        apply hPrefix index
        exact lt_of_lt_of_le hIndex hBefore)
      have hAdvance : advance choose first previous =
          advance choose second previous :=
        advance_causal choose first second previous (by
          intro index hIndex
          apply hPrefix index
          exact hIndex)
      change advance choose first previous =
        advance choose second (stateAt choose second steps start)
      rw [← hPrevious]
      exact hAdvance

/-- Any observed next-call descriptor is fixed by the bytes preceding its
starting cursor. This is the exact non-anticipation shape needed by the
stopped-offset probability theorem. -/
theorem nextCall_causal (choose : RunState → Option CallSpec)
    (first second : Nat → Fin 256) (steps : Nat) (start : RunState)
    (offset : Nat) (spec : CallSpec)
    (hCall : nextCall choose first steps start = some (offset, spec))
    (hPrefix : ∀ index < offset, first index = second index) :
    nextCall choose second steps start = some (offset, spec) := by
  let state := stateAt choose first steps start
  have hOffset : state.cursor = offset := by
    change (choose state).map (fun selected =>
      (state.cursor, selected)) = some (offset, spec) at hCall
    cases hChoice : choose state with
    | none =>
        simp only [hChoice, Option.map_none] at hCall
        cases hCall
    | some selected =>
        simp only [hChoice, Option.map_some, Option.some.injEq,
          Prod.mk.injEq] at hCall
        exact hCall.1
  have hState := stateAt_causal choose first second steps start (by
    intro index hIndex
    apply hPrefix index
    rw [← hOffset]
    exact hIndex)
  unfold nextCall at hCall ⊢
  rw [← hState]
  exact hCall

/-- Every realized next-call descriptor is a cylinder event over the bytes
before its starting offset. This constructs the measurable prefix event
rather than leaving non-anticipation as an informal source assumption. -/
theorem nextCall_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω]
    (choose : RunState → Option CallSpec)
    (bytes : Nat → Ω → Fin 256)
    (steps : Nat) (start : RunState)
    (offset : Nat) (spec : CallSpec) :
    ∃ pastEvent : Set (Finset.range offset → Fin 256),
      MeasurableSet pastEvent ∧
      {ω | nextCall choose (fun index => bytes index ω)
        steps start = some (offset, spec)} =
          pastBytes bytes offset ⁻¹' pastEvent := by
  let pastEvent : Set (Finset.range offset → Fin 256) :=
    {prior | ∃ ω,
      pastBytes bytes offset ω = prior ∧
      nextCall choose (fun index => bytes index ω)
        steps start = some (offset, spec)}
  refine ⟨pastEvent, (Set.toFinite _).measurableSet, ?_⟩
  ext ω
  constructor
  · intro hCall
    exact ⟨ω, rfl, hCall⟩
  · rintro ⟨witness, hPrefix, hCall⟩
    apply nextCall_causal choose
      (fun index => bytes index witness)
      (fun index => bytes index ω)
      steps start offset spec hCall
    intro index hIndex
    have hMember : index ∈ Finset.range offset :=
      Finset.mem_range.mpr hIndex
    have hSame := congrArg (fun prior => prior ⟨index, hMember⟩)
      hPrefix
    simpa only [pastBytes] using hSame

/-- A deterministic tag on the next call, such as its RSA round/candidate
slot, does not change the past-byte measurability argument. -/
def taggedNextCall {Label : Type*}
    (choose : RunState → Option CallSpec)
    (tag : RunState → Option Label)
    (bytes : Nat → Fin 256) (steps : Nat)
    (start : RunState) : Option (Nat × Label) :=
  (tag (stateAt choose bytes steps start)).map
    (fun label => ((stateAt choose bytes steps start).cursor, label))

theorem taggedNextCall_causal {Label : Type*}
    (choose : RunState → Option CallSpec)
    (tag : RunState → Option Label)
    (first second : Nat → Fin 256) (steps : Nat) (start : RunState)
    (offset : Nat) (label : Label)
    (hCall : taggedNextCall choose tag first steps start =
      some (offset, label))
    (hPrefix : ∀ index < offset, first index = second index) :
    taggedNextCall choose tag second steps start =
      some (offset, label) := by
  let state := stateAt choose first steps start
  have hOffset : state.cursor = offset := by
    change (tag state).map (fun selected =>
      (state.cursor, selected)) = some (offset, label) at hCall
    cases hTag : tag state with
    | none =>
        simp only [hTag, Option.map_none] at hCall
        cases hCall
    | some selected =>
        simp only [hTag, Option.map_some, Option.some.injEq,
          Prod.mk.injEq] at hCall
        exact hCall.1
  have hState := stateAt_causal choose first second steps start (by
    intro index hIndex
    apply hPrefix index
    rw [← hOffset]
    exact hIndex)
  unfold taggedNextCall at hCall ⊢
  rw [← hState]
  exact hCall

theorem taggedNextCall_fiber_is_prefix
    {Ω Label : Type*} [MeasurableSpace Ω]
    (choose : RunState → Option CallSpec)
    (tag : RunState → Option Label)
    (bytes : Nat → Ω → Fin 256)
    (steps : Nat) (start : RunState)
    (offset : Nat) (label : Label) :
    ∃ pastEvent : Set (Finset.range offset → Fin 256),
      MeasurableSet pastEvent ∧
      {ω | taggedNextCall choose tag
        (fun index => bytes index ω) steps start =
          some (offset, label)} =
            pastBytes bytes offset ⁻¹' pastEvent := by
  let pastEvent : Set (Finset.range offset → Fin 256) :=
    {prior | ∃ ω,
      pastBytes bytes offset ω = prior ∧
      taggedNextCall choose tag (fun index => bytes index ω)
        steps start = some (offset, label)}
  refine ⟨pastEvent, (Set.toFinite _).measurableSet, ?_⟩
  ext ω
  constructor
  · intro hCall
    exact ⟨ω, rfl, hCall⟩
  · rintro ⟨witness, hPrefix, hCall⟩
    apply taggedNextCall_causal choose tag
      (fun index => bytes index witness)
      (fun index => bytes index ω)
      steps start offset label hCall
    intro index hIndex
    have hMember : index ∈ Finset.range offset :=
      Finset.mem_range.mpr hIndex
    have hSame := congrArg (fun prior => prior ⟨index, hMember⟩)
      hPrefix
    simpa only [pastBytes] using hSame

end Cryptopals.Rsa39AdaptiveCursorTrace
