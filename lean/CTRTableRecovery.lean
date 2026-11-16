import Solution3_20

set_option autoImplicit false

/-! Complete ragged/common-width row reconstruction. Public cribs contain
plaintext bytes with row/column positions; masks are derived from ciphertext.
The true stream occurs only in correctness domains, never runtime inputs. -/
namespace Cryptopals.CTRTableRecovery

open FixedXor CTR CTRSubstitution CTRStatistics

def width : List (List Byte) → Nat
  | [] => 0
  | row :: rest => max row.length (width rest)

theorem row_within_width (rows : List (List Byte)) (row : List Byte) (member : row ∈ rows) :
    row.length ≤ width rows := by
  induction rows with
  | nil => simp at member
  | cons first rest ih =>
      rcases List.mem_cons.mp member with same | later
      · subst row; exact Nat.le_max_left _ _
      · exact Nat.le_trans (ih later) (Nat.le_max_right _ _)

def column (rows : List (List Byte)) (position : Nat) : List Byte :=
  rows.filterMap (fun row => row[position]?)

theorem column_membership (rows : List (List Byte)) (position : Nat) (value : Byte) :
    value ∈ column rows position ↔ ∃ row ∈ rows, row[position]? = some value :=
  List.mem_filterMap

structure Crib where
  row : Nat
  position : Nat
  plaintext : Byte
  deriving DecidableEq

abbrev Constraint := Nat × Byte

def deriveCrib (rows : List (List Byte)) (crib : Crib) : Option Constraint :=
  rows[crib.row]?.bind fun row =>
    row[crib.position]?.map fun ciphertext => (crib.position, ciphertext ^^^ crib.plaintext)

def deriveAll (rows : List (List Byte)) : List Crib → Option (List Constraint)
  | [] => some []
  | crib :: rest => (deriveCrib rows crib).bind fun constraint =>
      (deriveAll rows rest).map (List.cons constraint)

def CribTrue (rows : List (List Byte)) (crib : Crib) : Prop :=
  ∃ row, rows[crib.row]? = some row ∧ row[crib.position]? = some crib.plaintext

theorem stream_at (stream : Nat → Byte) (offset : Nat) (row : List Byte)
    (position : Nat) (value : Byte) (found : row[position]? = some value) :
    (applyStream stream offset row)[position]? = some (value ^^^ stream (offset + position)) := by
  induction row generalizing offset position with
  | nil => simp at found
  | cons first rest ih =>
      cases position with
      | zero =>
          simp only [List.getElem?_cons_zero, Option.some.injEq] at found
          subst value
          simp only [applyStream, List.getElem?_cons_zero, Nat.add_zero]
      | succ position =>
          simp only [List.getElem?_cons_succ] at found
          simpa only [applyStream, List.getElem?_cons_succ, Nat.add_assoc, Nat.add_comm 1 position]
            using ih (offset + 1) position found

theorem crib_derives_true_mask (stream : Nat → Byte) (plaintext : List (List Byte)) (crib : Crib)
    (truth : CribTrue plaintext crib) :
    deriveCrib (encryptRows stream plaintext) crib = some (crib.position, stream crib.position) := by
  obtain ⟨row, rowFound, byteFound⟩ := truth
  have encrypted := stream_at stream 0 row crib.position crib.plaintext byteFound
  simp only [Nat.zero_add] at encrypted
  simp only [deriveCrib, encryptRows, List.getElem?_map, rowFound, Option.map_some,
    Option.bind_some, encrypted, crib_recovers_stream]

theorem all_cribs_derive (stream : Nat → Byte) (plaintext : List (List Byte)) (cribs : List Crib)
    (truth : ∀ crib ∈ cribs, CribTrue plaintext crib) :
    ∃ constraints, deriveAll (encryptRows stream plaintext) cribs = some constraints ∧
      ∀ constraint ∈ constraints, constraint.2 = stream constraint.1 := by
  induction cribs with
  | nil => exact ⟨[], rfl, by simp⟩
  | cons crib rest ih =>
      obtain ⟨constraints, returned, masks⟩ := ih (fun value member => truth value (List.mem_cons_of_mem _ member))
      refine ⟨(crib.position, stream crib.position) :: constraints, ?_, ?_⟩
      · simp only [deriveAll, crib_derives_true_mask stream plaintext crib (truth crib (List.mem_cons_self)),
          Option.bind_some, returned, Option.map_some]
      · intro constraint member
        rcases List.mem_cons.mp member with same | later
        · subst constraint; rfl
        · exact masks constraint later

def consistent (constraints : List Constraint) : Bool :=
  constraints.all fun first => constraints.all fun second =>
    decide (first.1 = second.1 → first.2 = second.2)

theorem true_constraints_consistent (stream : Nat → Byte) (constraints : List Constraint)
    (truth : ∀ constraint ∈ constraints, constraint.2 = stream constraint.1) : consistent constraints = true := by
  simp only [consistent, List.all_eq_true, decide_eq_true_eq]
  intro first firstMember second secondMember same
  rw [truth first firstMember, truth second secondMember, same]

def hint (constraints : List Constraint) (position : Nat) : Option Constraint :=
  constraints.find? (fun constraint => constraint.1 == position)

def chooseMask (rows : List (List Byte)) (constraints : List Constraint) (position : Nat) : Byte :=
  match hint constraints position with
  | some constraint => constraint.2
  | none => estimate (position == 0) (column rows position)

def inferMask (rows : List (List Byte)) (constraints : List Constraint) : List Byte :=
  List.ofFn (fun position : Fin (width rows) => chooseMask rows constraints position.val)

theorem inferred_mask_length (rows : List (List Byte)) (constraints : List Constraint) :
    (inferMask rows constraints).length = width rows := by simp only [inferMask, List.length_ofFn]

def Separated (rows : List (List Byte)) (constraints : List Constraint) (stream : Nat → Byte) : Prop :=
  ∀ position : Fin (width rows), hint constraints position.val = none → ∀ other : Byte,
    other ≠ stream position.val →
      columnScore (position.val == 0) (column rows position.val) other <
        columnScore (position.val == 0) (column rows position.val) (stream position.val)

theorem chosen_mask_correct (rows : List (List Byte)) (constraints : List Constraint) (stream : Nat → Byte)
    (truth : ∀ constraint ∈ constraints, constraint.2 = stream constraint.1)
    (separated : Separated rows constraints stream) (position : Fin (width rows)) :
    chooseMask rows constraints position.val = stream position.val := by
  unfold chooseMask
  cases found : hint constraints position.val with
  | none => exact estimate_recovers_unique _ _ _ (separated position found)
  | some constraint =>
      have member := List.mem_of_find?_eq_some (by simpa only [hint] using found)
      have same : constraint.1 = position.val := by
        have accepted := List.find?_some (by simpa only [hint] using found)
        simpa only [beq_iff_eq] using accepted
      change constraint.2 = stream position.val
      rw [truth constraint member, same]

theorem inferred_mask_correct (rows : List (List Byte)) (constraints : List Constraint) (stream : Nat → Byte)
    (truth : ∀ constraint ∈ constraints, constraint.2 = stream constraint.1)
    (separated : Separated rows constraints stream) (position : Fin (width rows)) :
    (inferMask rows constraints).getD position.val 0 = stream position.val := by
  simpa only [inferMask, List.getD_eq_getElem?_getD, List.getElem?_ofFn, position.isLt,
    ↓reduceDIte, Option.getD_some] using chosen_mask_correct rows constraints stream truth separated position

def restore (rows : List (List Byte)) (mask : List Byte) : List (List Byte) :=
  rows.map (applyStream (fun position => mask.getD position 0) 0)

def recover (rows : List (List Byte)) (cribs : List Crib) : Option (List (List Byte)) :=
  (deriveAll rows cribs).bind fun constraints =>
    if consistent constraints then some (restore rows (inferMask rows constraints)) else none

theorem derive_all_rejection_iff (rows : List (List Byte)) (cribs : List Crib) :
    deriveAll rows cribs = none ↔ ∃ crib ∈ cribs, deriveCrib rows crib = none := by
  induction cribs with
  | nil => simp [deriveAll]
  | cons first rest ih =>
      cases one : deriveCrib rows first <;> cases later : deriveAll rows rest <;>
        simp [deriveAll, one, later, ← ih]

theorem derived_constraint_count (rows : List (List Byte)) (cribs : List Crib)
    (constraints : List Constraint) (returned : deriveAll rows cribs = some constraints) :
    constraints.length = cribs.length := by
  induction cribs generalizing constraints with
  | nil => have same := Option.some.inj returned; subst constraints; rfl
  | cons first rest ih =>
      cases one : deriveCrib rows first <;> cases later : deriveAll rows rest <;>
        simp only [deriveAll, one, later, Option.bind_none, Option.bind_some,
          Option.map_none, Option.map_some, reduceCtorEq] at returned
      next constraint tail =>
        have same := Option.some.inj returned
        subst constraints
        simp only [List.length_cons, ih tail later]

theorem recover_rejection_iff (rows : List (List Byte)) (cribs : List Crib) :
    recover rows cribs = none ↔ deriveAll rows cribs = none ∨
      ∃ constraints, deriveAll rows cribs = some constraints ∧ consistent constraints = false := by
  cases returned : deriveAll rows cribs with
  | none => simp [recover, returned]
  | some constraints =>
      cases checked : consistent constraints <;> simp [recover, returned, checked]

theorem column_length_bound (rows : List (List Byte)) (position : Nat) :
    (column rows position).length ≤ rows.length := List.length_filterMap_le _ _

theorem successful_output_shape (rows : List (List Byte)) (cribs : List Crib)
    (output : List (List Byte)) (returned : recover rows cribs = some output) :
    output.length = rows.length ∧ output.map List.length = rows.map List.length := by
  unfold recover at returned
  cases derived : deriveAll rows cribs with
  | none => simp [derived] at returned
  | some constraints =>
      simp only [derived, Option.bind_some] at returned
      split at returned
      next accepted =>
        have same := Option.some.inj returned
        subst output
        simp [restore, List.map_map, Function.comp_def, applyStream_length]
      next rejected => contradiction

theorem finite_column_candidate_slots (rows : List (List Byte)) :
    SingleByteXor.keys.length * width rows = 256 * width rows := by
  simp only [SingleByteXor.keys, List.length_ofFn]

theorem streams_agree_on_data (first second : Nat → Byte) (offset : Nat) (data : List Byte)
    (same : ∀ index < data.length, first (offset + index) = second (offset + index)) :
    applyStream first offset data = applyStream second offset data := by
  induction data generalizing offset with
  | nil => rfl
  | cons value rest ih =>
      have head := same 0 (by simp)
      simp only [Nat.add_zero] at head
      simp only [applyStream, head]
      congr 1
      apply ih
      intro index within
      have later := same (index + 1) (by simpa using within)
      simpa only [Nat.add_assoc, Nat.add_comm 1 index] using later

theorem restore_complete_rows (stream : Nat → Byte) (plaintext : List (List Byte)) (mask : List Byte)
    (correct : ∀ position < width (encryptRows stream plaintext), mask.getD position 0 = stream position) :
    restore (encryptRows stream plaintext) mask = plaintext := by
  simp only [restore, encryptRows, List.map_map, Function.comp_def]
  refine Eq.trans (b := plaintext.map id) ?_ (List.map_id plaintext)
  apply List.map_congr_left
  intro row member
  have bound := row_within_width (encryptRows stream plaintext) (applyStream stream 0 row)
    (List.mem_map.mpr ⟨row, member, rfl⟩)
  rw [applyStream_length] at bound
  rw [streams_agree_on_data (fun position => mask.getD position 0) stream 0
      (applyStream stream 0 row) (by
        intro index within
        simp only [applyStream_length] at within
        simpa only [Nat.zero_add] using correct index (Nat.lt_of_lt_of_le within bound)),
    applyStream_twice]
  rfl

theorem complete_ragged_recovery (stream : Nat → Byte) (plaintext : List (List Byte)) (cribs : List Crib)
    (truth : ∀ crib ∈ cribs, CribTrue plaintext crib)
    (columns : ∀ constraints, deriveAll (encryptRows stream plaintext) cribs = some constraints →
      Separated (encryptRows stream plaintext) constraints stream) :
    recover (encryptRows stream plaintext) cribs = some plaintext := by
  obtain ⟨constraints, returned, masks⟩ := all_cribs_derive stream plaintext cribs truth
  have agreement := true_constraints_consistent stream constraints masks
  unfold recover
  rw [returned]
  simp only [Option.bind_some, agreement, ↓reduceIte]
  congr 1
  apply restore_complete_rows
  intro position within
  exact inferred_mask_correct _ constraints stream masks (columns constraints returned) ⟨position, within⟩

def commonWidth : List (List Byte) → Nat
  | [] => 0
  | [row] => row.length
  | first :: second :: rest => min first.length (commonWidth (second :: rest))

theorem common_width_bound (rows : List (List Byte)) (row : List Byte) (member : row ∈ rows) :
    commonWidth rows ≤ row.length := by
  induction rows with
  | nil => simp at member
  | cons first rest ih =>
      cases rest with
      | nil =>
          have same : row = first := by simpa using member
          subst row
          exact Nat.le_refl _
      | cons second rest =>
          rcases List.mem_cons.mp member with same | later
          · subst row; exact Nat.min_le_left _ _
          · exact Nat.le_trans (Nat.min_le_right _ _) (ih later)

theorem common_width_encryption (stream : Nat → Byte) (rows : List (List Byte)) :
    commonWidth (encryptRows stream rows) = commonWidth rows := by
  induction rows with
  | nil => rfl
  | cons first rest ih =>
      cases rest with
      | nil => simp only [encryptRows, List.map_cons, List.map_nil, commonWidth, applyStream_length]
      | cons second rest =>
          simpa only [encryptRows, List.map_cons, commonWidth, applyStream_length] using
            congrArg (Nat.min first.length) ih

def truncate (rows : List (List Byte)) : List (List Byte) := rows.map (List.take (commonWidth rows))

theorem truncated_row_width (rows : List (List Byte)) (row : List Byte) (member : row ∈ truncate rows) :
    row.length = commonWidth rows := by
  obtain ⟨source, original, same⟩ := List.mem_map.mp member
  rw [← same, List.length_take, Nat.min_eq_left (common_width_bound rows source original)]

theorem truncate_encrypts (stream : Nat → Byte) (rows : List (List Byte)) :
    truncate (encryptRows stream rows) = encryptRows stream (truncate rows) := by
  simp only [truncate]
  rw [common_width_encryption]
  simp only [encryptRows, List.map_map, Function.comp_def]
  apply List.map_congr_left
  intro row member
  exact applyStream_take stream 0 (commonWidth rows) row

def recoverCommon (rows : List (List Byte)) : Option (List (List Byte)) := recover (truncate rows) []

theorem complete_common_recovery (stream : Nat → Byte) (plaintext : List (List Byte))
    (columns : ∀ constraints, deriveAll (encryptRows stream (truncate plaintext)) [] = some constraints →
      Separated (encryptRows stream (truncate plaintext)) constraints stream) :
    recoverCommon (encryptRows stream plaintext) = some (truncate plaintext) := by
  unfold recoverCommon
  rw [truncate_encrypts]
  exact complete_ragged_recovery stream (truncate plaintext) [] (by simp) columns

end Cryptopals.CTRTableRecovery
