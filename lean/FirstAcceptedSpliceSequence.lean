import FirstAcceptedVariableSplice
import Mathlib.Data.Fintype.Vector

set_option autoImplicit false
set_option Elab.async false

/-! Iterating the stopped-word splice is a global coordinate bijection.
    Every table may stop at a different, data-dependent word. The residual
    tape is carried to the next request, while each filler block is fresh. -/
namespace Cryptopals.FirstAcceptedSpliceSequence

open Cryptopals.FirstAcceptedVariableSplice

abbrev Tape (Raw : Type*) (length : Nat) := List.Vector Raw length

abbrev Block (Raw : Type*) (cap : Nat) := Tape Raw cap

def stepEquiv {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength) :
    (Tape Raw tapeLength × Block Raw cap) ≃
      (Block Raw cap × Tape Raw tapeLength) where
  toFun pair :=
    let result := spliceEquiv good cap tapeLength capBound
      ⟨(pair.1.val, pair.2.val), pair.1.property, pair.2.property⟩
    (⟨result.val.1, result.property.1⟩,
      ⟨result.val.2, result.property.2⟩)
  invFun pair :=
    let result := (spliceEquiv good cap tapeLength capBound).symm
      ⟨(pair.1.val, pair.2.val), pair.1.property, pair.2.property⟩
    (⟨result.val.1, result.property.1⟩,
      ⟨result.val.2, result.property.2⟩)
  left_inv pair := by
    apply Prod.ext
    · apply Subtype.ext
      exact congrArg Prod.fst
        (unsplice_splice good cap tapeLength pair.1.val pair.2.val
          pair.1.property pair.2.property capBound)
    · apply Subtype.ext
      exact congrArg Prod.snd
        (unsplice_splice good cap tapeLength pair.1.val pair.2.val
          pair.1.property pair.2.property capBound)
  right_inv pair := by
    apply Prod.ext
    · apply Subtype.ext
      exact congrArg Prod.fst
        (splice_unsplice good cap tapeLength pair.1.val pair.2.val
          pair.1.property pair.2.property capBound)
    · apply Subtype.ext
      exact congrArg Prod.snd
        (splice_unsplice good cap tapeLength pair.1.val pair.2.val
          pair.1.property pair.2.property capBound)

def run {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength)
    (tape : Tape Raw tapeLength) :
    List (Block Raw cap) → List (Block Raw cap) × Tape Raw tapeLength
  | [] => ([], tape)
  | filler :: fillers =>
      let (table, nextTape) := stepEquiv good cap tapeLength capBound
        (tape, filler)
      let (tables, finalTape) := run good cap tapeLength capBound
        nextTape fillers
      (table :: tables, finalTape)

def undo {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength) :
    List (Block Raw cap) → Tape Raw tapeLength →
      Tape Raw tapeLength × List (Block Raw cap)
  | [], finalTape => (finalTape, [])
  | table :: tables, finalTape =>
      let (nextTape, fillers) := undo good cap tapeLength capBound
        tables finalTape
      let (priorTape, filler) :=
        (stepEquiv good cap tapeLength capBound).symm (table, nextTape)
      (priorTape, filler :: fillers)

theorem run_length {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength)
    (tape : Tape Raw tapeLength) (fillers : List (Block Raw cap)) :
    (run good cap tapeLength capBound tape fillers).1.length =
      fillers.length := by
  induction fillers generalizing tape with
  | nil => rfl
  | cons filler rest ih =>
      simp only [run]
      cases hstep : stepEquiv good cap tapeLength capBound
          (tape, filler) with
      | mk table nextTape =>
          simp only
          cases hrun : run good cap tapeLength capBound nextTape rest with
          | mk tables finalTape =>
              simp only [List.length_cons]
              have tailLength := ih nextTape
              simp only [hrun] at tailLength
              exact congrArg Nat.succ tailLength

theorem undo_length {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength)
    (tables : List (Block Raw cap)) (finalTape : Tape Raw tapeLength) :
    (undo good cap tapeLength capBound tables finalTape).2.length =
      tables.length := by
  induction tables generalizing finalTape with
  | nil => rfl
  | cons table rest ih =>
      simp only [undo]
      cases hundo : undo good cap tapeLength capBound rest finalTape with
      | mk nextTape fillers =>
          cases hstep : (stepEquiv good cap tapeLength capBound).symm
              (table, nextTape) with
          | mk priorTape filler =>
              simp only [List.length_cons]
              have tailLength := ih finalTape
              simp only [hundo] at tailLength
              exact congrArg Nat.succ tailLength

theorem undo_run {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength)
    (tape : Tape Raw tapeLength) (fillers : List (Block Raw cap)) :
    undo good cap tapeLength capBound
      (run good cap tapeLength capBound tape fillers).1
      (run good cap tapeLength capBound tape fillers).2 =
        (tape, fillers) := by
  induction fillers generalizing tape with
  | nil => rfl
  | cons filler rest ih =>
      simp only [run]
      cases hstep : stepEquiv good cap tapeLength capBound
          (tape, filler) with
      | mk table nextTape =>
          simp only
          cases hrun : run good cap tapeLength capBound nextTape rest with
          | mk tables finalTape =>
              have tail := ih nextTape
              simp only [hrun] at tail
              simp only [undo, tail]
              have back := (stepEquiv good cap tapeLength capBound).symm_apply_apply
                (tape, filler)
              simp only [hstep] at back
              simp only [back]

theorem run_undo {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength)
    (tables : List (Block Raw cap)) (finalTape : Tape Raw tapeLength) :
    run good cap tapeLength capBound
      (undo good cap tapeLength capBound tables finalTape).1
      (undo good cap tapeLength capBound tables finalTape).2 =
        (tables, finalTape) := by
  induction tables generalizing finalTape with
  | nil => rfl
  | cons table rest ih =>
      simp only [undo]
      cases hundo : undo good cap tapeLength capBound rest finalTape with
      | mk nextTape fillers =>
          simp only
          cases hstep : (stepEquiv good cap tapeLength capBound).symm
              (table, nextTape) with
          | mk priorTape filler =>
              simp only [run]
              have forward := (stepEquiv good cap tapeLength capBound).apply_symm_apply
                (table, nextTape)
              simp only [hstep] at forward
              simp only [forward]
              have tail := ih finalTape
              simp only [hundo] at tail
              simp only [tail]

def sequenceEquiv {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength) :
    (Tape Raw tapeLength × List (Block Raw cap)) ≃
      (List (Block Raw cap) × Tape Raw tapeLength) where
  toFun pair := run good cap tapeLength capBound pair.1 pair.2
  invFun pair := undo good cap tapeLength capBound pair.1 pair.2
  left_inv pair := undo_run good cap tapeLength capBound pair.1 pair.2
  right_inv pair := run_undo good cap tapeLength capBound pair.1 pair.2

abbrev SourceSequence (Raw : Type*) (cap tapeLength requests : Nat) :=
  Tape Raw tapeLength × List.Vector (Block Raw cap) requests

abbrev TableSequence (Raw : Type*) (cap tapeLength requests : Nat) :=
  List.Vector (Block Raw cap) requests × Tape Raw tapeLength

def boundedSequenceEquiv {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength requests : Nat) (capBound : cap ≤ tapeLength) :
    SourceSequence Raw cap tapeLength requests ≃
      TableSequence Raw cap tapeLength requests where
  toFun pair :=
    let result := sequenceEquiv good cap tapeLength capBound
      (pair.1, pair.2.val)
    (⟨result.1,
      (run_length good cap tapeLength capBound pair.1 pair.2.val).trans
        pair.2.property⟩, result.2)
  invFun pair :=
    let result := (sequenceEquiv good cap tapeLength capBound).symm
      (pair.1.val, pair.2)
    (result.1, ⟨result.2,
      (undo_length good cap tapeLength capBound pair.1.val pair.2).trans
        pair.1.property⟩)
  left_inv pair := by
    have roundtrip :=
      (sequenceEquiv good cap tapeLength capBound).symm_apply_apply
        (pair.1, pair.2.val)
    apply Prod.ext
    · change ((sequenceEquiv good cap tapeLength capBound).symm
          (sequenceEquiv good cap tapeLength capBound
            (pair.1, pair.2.val))).1 = pair.1
      exact congrArg Prod.fst roundtrip
    · apply Subtype.ext
      change ((sequenceEquiv good cap tapeLength capBound).symm
          (sequenceEquiv good cap tapeLength capBound
            (pair.1, pair.2.val))).2 = pair.2.val
      exact congrArg Prod.snd roundtrip
  right_inv pair := by
    have roundtrip :=
      (sequenceEquiv good cap tapeLength capBound).apply_symm_apply
        (pair.1.val, pair.2)
    apply Prod.ext
    · apply Subtype.ext
      change (sequenceEquiv good cap tapeLength capBound
          ((sequenceEquiv good cap tapeLength capBound).symm
            (pair.1.val, pair.2))).1 = pair.1.val
      exact congrArg Prod.fst roundtrip
    · change (sequenceEquiv good cap tapeLength capBound
          ((sequenceEquiv good cap tapeLength capBound).symm
            (pair.1.val, pair.2))).2 = pair.2
      exact congrArg Prod.snd roundtrip

theorem uniform_bounded_sequence {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength requests : Nat) (capBound : cap ≤ tapeLength)
    [Fintype (SourceSequence Raw cap tapeLength requests)]
    [Fintype (TableSequence Raw cap tapeLength requests)]
    [MeasurableSpace (SourceSequence Raw cap tapeLength requests)]
    [MeasurableSingletonClass (SourceSequence Raw cap tapeLength requests)]
    [MeasurableSpace (TableSequence Raw cap tapeLength requests)]
    [MeasurableSingletonClass (TableSequence Raw cap tapeLength requests)] :
    (ProbabilityTheory.uniformOn
      (Set.univ : Set (SourceSequence Raw cap tapeLength requests))).map
        (boundedSequenceEquiv good cap tapeLength requests capBound) =
      ProbabilityTheory.uniformOn
        (Set.univ : Set (TableSequence Raw cap tapeLength requests)) := by
  exact Cryptopals.FiniteSourceEquivUniform.uniform_equiv
    (boundedSequenceEquiv good cap tapeLength requests capBound)

end Cryptopals.FirstAcceptedSpliceSequence
