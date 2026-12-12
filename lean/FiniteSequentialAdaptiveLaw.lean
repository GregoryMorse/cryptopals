import FiniteAdaptiveTranscriptEvent
import Mathlib.Data.Fintype.Vector
import Mathlib.Data.Fintype.BigOperators
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! A causal controller reading independent table values in request order
    gives each full finite transcript the same probability as a controller
    reading fresh, distinct coordinates of an indexed product source. -/
namespace Cryptopals.FiniteSequentialAdaptiveLaw

open Cryptopals.FiniteAdaptiveTranscriptEvent

def observedFromSequence {Index α : Type*}
    (next : List α → Option Index) (history : List α) :
    Nat → List α → List α
  | 0, _ => []
  | _ + 1, [] => []
  | fuel + 1, value :: rest =>
      match next history with
      | none => []
      | some _ =>
          value :: observedFromSequence next (history ++ [value]) fuel rest

theorem observed_sequence_length_le {Index α : Type*}
    (next : List α → Option Index) (history source : List α) (fuel : Nat) :
    (observedFromSequence next history fuel source).length ≤ fuel := by
  induction fuel generalizing history source with
  | zero => simp [observedFromSequence]
  | succ previous ih =>
      cases source with
      | nil => simp [observedFromSequence]
      | cons value rest =>
          cases chosen : next history with
          | none => simp [observedFromSequence, chosen]
          | some slot =>
              simp only [observedFromSequence, chosen, List.length_cons]
              exact Nat.succ_le_succ (ih (history ++ [value]) rest)

theorem observed_sequence_requested_full {Index α : Type*}
    (next : List α → Option Index) (history source : List α) (fuel : Nat) :
    (requestedSlots next history
      (observedFromSequence next history fuel source)).length =
        (observedFromSequence next history fuel source).length := by
  induction fuel generalizing history source with
  | zero => simp [observedFromSequence, requestedSlots]
  | succ previous ih =>
      cases source with
      | nil => simp [observedFromSequence, requestedSlots]
      | cons value rest =>
          cases chosen : next history with
          | none => simp [observedFromSequence, requestedSlots, chosen]
          | some slot =>
              simpa [observedFromSequence, requestedSlots, chosen] using
                congrArg Nat.succ (ih (history ++ [value]) rest)

theorem observed_oracle_requested_full {Index α : Type*}
    (next : List α → Option Index) (oracle : Index → α)
    (history : List α) (fuel : Nat) :
    (requestedSlots next history
      (observedFromOracle next oracle history fuel)).length =
        (observedFromOracle next oracle history fuel).length := by
  induction fuel generalizing history with
  | zero => simp [observedFromOracle, requestedSlots]
  | succ previous ih =>
      cases chosen : next history with
      | none => simp [observedFromOracle, requestedSlots, chosen]
      | some slot =>
          simpa [observedFromOracle, requestedSlots, chosen] using
            congrArg Nat.succ (ih (history ++ [oracle slot]))

theorem observed_sequence_exact_iff_prefix {Index α : Type*}
    (next : List α → Option Index) (history values source : List α)
    (full : (requestedSlots next history values).length = values.length) :
    observedFromSequence next history values.length source = values ↔
      source.take values.length = values := by
  induction values generalizing history source with
  | nil => simp [observedFromSequence]
  | cons value rest ih =>
      cases chosen : next history with
      | none => simp [requestedSlots, chosen] at full
      | some slot =>
          have tailFull :
              (requestedSlots next (history ++ [value]) rest).length =
                rest.length := by
            simpa [requestedSlots, chosen] using full
          cases source with
          | nil => simp [observedFromSequence]
          | cons first later =>
              have tail := ih (history ++ [value]) later tailFull
              simp only [observedFromSequence, chosen,
                List.length_cons, List.take_succ_cons, List.cons.injEq]
              exact and_congr_right (fun equal => by
                subst first
                exact tail)

def TerminalCondition {Index α : Type*}
    (next : List α → Option Index) (history values : List α)
    (fuel : Nat) : Prop :=
  values.length = fuel ∨ next (history ++ values) = none

theorem observed_sequence_terminal_iff_prefix {Index α : Type*}
    (next : List α → Option Index) (history values source : List α)
    (fuel : Nat) (sourceLength : source.length = fuel)
    (within : values.length ≤ fuel)
    (full : (requestedSlots next history values).length = values.length) :
    observedFromSequence next history fuel source = values ↔
      observedFromSequence next history values.length source = values ∧
        TerminalCondition next history values fuel := by
  induction values generalizing history source fuel with
  | nil =>
      cases fuel with
      | zero => simp [observedFromSequence, TerminalCondition]
      | succ previous =>
          cases source with
          | nil => simp at sourceLength
          | cons head rest =>
              cases chosen : next history with
              | none => simp [observedFromSequence, TerminalCondition, chosen]
              | some slot => simp [observedFromSequence, TerminalCondition, chosen]
  | cons value rest ih =>
      cases fuel with
      | zero => simp at within
      | succ previous =>
          cases source with
          | nil => simp at sourceLength
          | cons first later =>
              cases chosen : next history with
              | none => simp [requestedSlots, chosen] at full
              | some slot =>
                  have tailFull :
                      (requestedSlots next (history ++ [value]) rest).length =
                        rest.length := by
                    simpa [requestedSlots, chosen] using full
                  have tailWithin : rest.length ≤ previous := by
                    simp only [List.length_cons] at within
                    omega
                  have tailLength : later.length = previous := by
                    simp only [List.length_cons] at sourceLength
                    omega
                  have tail := ih (history ++ [value]) later previous
                    tailLength tailWithin tailFull
                  have terminalEq :
                      TerminalCondition next (history ++ [value]) rest previous ↔
                        TerminalCondition next history (value :: rest)
                          (previous + 1) := by
                    simp [TerminalCondition, List.append_assoc]
                  simp only [observedFromSequence, chosen, List.length_cons,
                    List.cons.injEq]
                  constructor
                  · intro ⟨equal, tailEvent⟩
                    subst first
                    obtain ⟨prefixEvent, terminal⟩ := tail.mp tailEvent
                    exact ⟨⟨rfl, prefixEvent⟩, terminalEq.mp terminal⟩
                  · intro ⟨⟨equal, prefixEvent⟩, terminal⟩
                    subst first
                    exact ⟨rfl, tail.mpr ⟨prefixEvent,
                      terminalEq.mpr terminal⟩⟩

theorem observed_oracle_terminal_iff_prefix {Index α : Type*}
    (next : List α → Option Index) (oracle : Index → α)
    (history values : List α) (fuel : Nat)
    (within : values.length ≤ fuel)
    (full : (requestedSlots next history values).length = values.length) :
    observedFromOracle next oracle history fuel = values ↔
      observedFromOracle next oracle history values.length = values ∧
        TerminalCondition next history values fuel := by
  induction values generalizing history fuel with
  | nil =>
      cases fuel with
      | zero => simp [observedFromOracle, TerminalCondition]
      | succ previous =>
          cases chosen : next history with
          | none => simp [observedFromOracle, TerminalCondition, chosen]
          | some slot => simp [observedFromOracle, TerminalCondition, chosen]
  | cons value rest ih =>
      cases fuel with
      | zero => simp at within
      | succ previous =>
          cases chosen : next history with
          | none => simp [requestedSlots, chosen] at full
          | some slot =>
              have tailFull :
                  (requestedSlots next (history ++ [value]) rest).length =
                    rest.length := by
                simpa [requestedSlots, chosen] using full
              have tailWithin : rest.length ≤ previous := by
                simp only [List.length_cons] at within
                omega
              have tail := ih (history ++ [value]) previous
                tailWithin tailFull
              have terminalEq :
                  TerminalCondition next (history ++ [value]) rest previous ↔
                    TerminalCondition next history (value :: rest)
                      (previous + 1) := by
                simp [TerminalCondition, List.append_assoc]
              by_cases equal : oracle slot = value
              · simp only [observedFromOracle, chosen, List.length_cons,
                  List.cons.injEq, equal, true_and]
                simpa only [equal, terminalEq] using tail
              · simp [observedFromOracle, chosen, equal]

def prefixFiberEquiv {α : Type*} (n : Nat) (values : List α)
    (within : values.length ≤ n) :
    {source : List.Vector α n //
      source.1.take values.length = values} ≃
      List.Vector α (n - values.length) where
  toFun source :=
    ⟨source.1.1.drop values.length, by
      simp [List.length_drop, source.1.2]⟩
  invFun tail :=
    ⟨⟨values ++ tail.1, by
        simp [tail.2]
        omega⟩, by
      simp only [List.take_append_length]⟩
  left_inv source := by
    apply Subtype.ext
    apply Subtype.ext
    have split := List.take_append_drop values.length source.1.1
    simpa only [source.2] using split
  right_inv tail := by
    apply Subtype.ext
    exact List.drop_append_length

theorem sequential_prefix_fiber_power {α : Type*}
    [Fintype α] [DecidableEq α]
    (n : Nat) (values : List α) (within : values.length ≤ n) :
    Fintype.card (List.Vector α n) =
      Fintype.card α ^ values.length *
        Fintype.card {source : List.Vector α n //
          source.1.take values.length = values} := by
  classical
  have fiberCard :
      Fintype.card {source : List.Vector α n //
        source.1.take values.length = values} =
        Fintype.card (List.Vector α (n - values.length)) :=
    Fintype.card_congr (prefixFiberEquiv n values within)
  rw [fiberCard, card_vector, card_vector]
  rw [← pow_add]
  congr 1
  omega

theorem adaptive_sequential_exact_transcript_power {Index α : Type*}
    [Fintype α] [DecidableEq α]
    (next : List α → Option Index) (history values : List α)
    (n : Nat) (within : values.length ≤ n)
    (full : (requestedSlots next history values).length = values.length) :
    Fintype.card (List.Vector α n) =
      Fintype.card α ^ values.length *
        Fintype.card {source : List.Vector α n //
          observedFromSequence next history values.length source.1 = values} := by
  classical
  let eventEquiv :
      {source : List.Vector α n //
        source.1.take values.length = values} ≃
        {source : List.Vector α n //
          observedFromSequence next history values.length
            source.1 = values} := {
    toFun source :=
      ⟨source.1,
        (observed_sequence_exact_iff_prefix next history values
          source.1.1 full).mpr source.2⟩
    invFun source :=
      ⟨source.1,
        (observed_sequence_exact_iff_prefix next history values
          source.1.1 full).mp source.2⟩
    left_inv source := Subtype.ext rfl
    right_inv source := Subtype.ext rfl
  }
  rw [← Fintype.card_congr eventEquiv]
  exact sequential_prefix_fiber_power n values within

theorem sequential_indexed_transcript_cross_count {Index α : Type*}
    [Fintype Index] [DecidableEq Index]
    [Fintype α] [DecidableEq α]
    (next : List α → Option Index) (history values : List α)
    (n : Nat) (within : values.length ≤ n)
    (full : (requestedSlots next history values).length = values.length)
    (distinct : (requestedSlots next history values).Nodup)
    (expected : Index → α)
    (expectedValues :
      (requestedSlots next history values).map expected = values) :
    Fintype.card (Index → α) *
        Fintype.card {source : List.Vector α n //
          observedFromSequence next history values.length source.1 = values} =
      Fintype.card (List.Vector α n) *
        Fintype.card {source : Index → α //
          observedFromOracle next source history values.length = values} := by
  have indexed := adaptive_exact_transcript_power next history values full
    distinct expected expectedValues
  have sequential := adaptive_sequential_exact_transcript_power next history
    values n within full
  rw [indexed, sequential]
  ring

theorem sequential_indexed_terminal_cross_count {Index α : Type*}
    [Fintype Index] [DecidableEq Index]
    [Fintype α] [DecidableEq α]
    (next : List α → Option Index) (history values : List α)
    (n : Nat) (within : values.length ≤ n)
    (full : (requestedSlots next history values).length = values.length)
    (distinct : (requestedSlots next history values).Nodup)
    (expected : Index → α)
    (expectedValues :
      (requestedSlots next history values).map expected = values) :
    Fintype.card (Index → α) *
        Fintype.card {source : List.Vector α n //
          observedFromSequence next history n source.1 = values} =
      Fintype.card (List.Vector α n) *
        Fintype.card {source : Index → α //
          observedFromOracle next source history n = values} := by
  classical
  by_cases terminal : TerminalCondition next history values n
  · let seqEquiv :
        {source : List.Vector α n //
          observedFromSequence next history n source.1 = values} ≃
          {source : List.Vector α n //
            observedFromSequence next history values.length
              source.1 = values} := {
      toFun := fun source => ⟨source.1,
        ((observed_sequence_terminal_iff_prefix next history values
          source.1.1 n source.1.2 within full).mp source.2).1⟩
      invFun := fun source => ⟨source.1,
        (observed_sequence_terminal_iff_prefix next history values
          source.1.1 n source.1.2 within full).mpr
            ⟨source.2, terminal⟩⟩
      left_inv := fun source => Subtype.ext rfl
      right_inv := fun source => Subtype.ext rfl
    }
    let oracleEquiv :
        {source : Index → α //
          observedFromOracle next source history n = values} ≃
          {source : Index → α //
            observedFromOracle next source history values.length = values} := {
      toFun := fun source => ⟨source.1,
        ((observed_oracle_terminal_iff_prefix next source.1 history
          values n within full).mp source.2).1⟩
      invFun := fun source => ⟨source.1,
        (observed_oracle_terminal_iff_prefix next source.1 history
          values n within full).mpr ⟨source.2, terminal⟩⟩
      left_inv := fun source => Subtype.ext rfl
      right_inv := fun source => Subtype.ext rfl
    }
    rw [Fintype.card_congr seqEquiv, Fintype.card_congr oracleEquiv]
    exact sequential_indexed_transcript_cross_count next history values n
      within full distinct expected expectedValues
  · have seqEmpty : IsEmpty {source : List.Vector α n //
        observedFromSequence next history n source.1 = values} :=
      ⟨fun source => terminal
        ((observed_sequence_terminal_iff_prefix next history values
          source.1.1 n source.1.2 within full).mp source.2).2⟩
    have oracleEmpty : IsEmpty {source : Index → α //
        observedFromOracle next source history n = values} :=
      ⟨fun source => terminal
        ((observed_oracle_terminal_iff_prefix next source.1 history
          values n within full).mp source.2).2⟩
    simp

theorem sequential_indexed_terminal_cross_count_all_values
    {Index α : Type*}
    [Fintype Index] [DecidableEq Index]
    [Fintype α] [DecidableEq α]
    (next : List α → Option Index) (history : List α) (n : Nat)
    (distinct : ∀ values : List α,
      (requestedSlots next history values).Nodup)
    (assignment : ∀ values : List α,
      (requestedSlots next history values).length = values.length →
        ∃ expected : Index → α,
          (requestedSlots next history values).map expected = values)
    (values : List α) :
    Fintype.card (Index → α) *
        Fintype.card {source : List.Vector α n //
          observedFromSequence next history n source.1 = values} =
      Fintype.card (List.Vector α n) *
        Fintype.card {source : Index → α //
          observedFromOracle next source history n = values} := by
  classical
  by_cases within : values.length ≤ n
  · by_cases full : (requestedSlots next history values).length =
        values.length
    · obtain ⟨expected, expectedValues⟩ := assignment values full
      exact sequential_indexed_terminal_cross_count next history values n
        within full (distinct values) expected expectedValues
    · have seqEmpty : IsEmpty {source : List.Vector α n //
          observedFromSequence next history n source.1 = values} :=
        ⟨fun source => by
          have reached := observed_sequence_requested_full next history
            source.1.1 n
          rw [source.2] at reached
          exact full reached⟩
      have oracleEmpty : IsEmpty {source : Index → α //
          observedFromOracle next source history n = values} :=
        ⟨fun source => by
          have reached := observed_oracle_requested_full next source.1
            history n
          rw [source.2] at reached
          exact full reached⟩
      simp only [Fintype.card_eq_zero, mul_zero]
  · have seqEmpty : IsEmpty {source : List.Vector α n //
        observedFromSequence next history n source.1 = values} :=
      ⟨fun source => by
        have reached := observed_sequence_length_le next history
          source.1.1 n
        rw [source.2] at reached
        exact within reached⟩
    have oracleEmpty : IsEmpty {source : Index → α //
        observedFromOracle next source history n = values} :=
      ⟨fun source => by
        have reached := observed_length_le next source.1 history n
        rw [source.2] at reached
        exact within reached⟩
    simp only [Fintype.card_eq_zero, mul_zero]

end Cryptopals.FiniteSequentialAdaptiveLaw
