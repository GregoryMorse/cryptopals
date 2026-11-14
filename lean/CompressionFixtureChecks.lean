import Std

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionFixtureChecks

abbrev Row := List (List Nat)

def total (cbc : Bool) (profile : List Nat) : Nat :=
  (profile.map fun length => if cbc then (length / 16 + 1) * 16 else length).sum

def winner (row : Row) (position : Nat) : List Nat := row[position]?.getD []

def checkRow (cbc : Bool) (position : Nat) (row : Row) : Bool :=
  decide (row.length = 65 ∧ position < row.length ∧ ∀ profile ∈ row, profile.length = 65) &&
    row.zipIdx.all (fun entry => decide (entry.2 = position ∨
      total cbc (winner row position) < total cbc entry.1))

def checkRows (rows : List (Nat × Row)) : Bool :=
  rows.all fun entry => checkRow false entry.1 entry.2 && checkRow true entry.1 entry.2

theorem checked_row_sound (cbc : Bool) (position : Nat) (row : Row)
    (accepted : checkRow cbc position row = true) :
    (row.length = 65 ∧ position < row.length ∧ ∀ profile ∈ row, profile.length = 65) ∧
      ∀ entry ∈ row.zipIdx, entry.2 ≠ position → total cbc (winner row position) < total cbc entry.1 := by
  have checked : decide (row.length = 65 ∧ position < row.length ∧ ∀ profile ∈ row, profile.length = 65) = true ∧
      row.zipIdx.all (fun entry => decide (entry.2 = position ∨
        total cbc (winner row position) < total cbc entry.1)) = true := by
    simpa only [checkRow, Bool.and_eq_true] using accepted
  refine ⟨of_decide_eq_true checked.1, ?_⟩
  intro entry present different
  have included := List.all_eq_true.mp checked.2 entry present
  exact (of_decide_eq_true included).resolve_left different

theorem checked_rows_sound (rows : List (Nat × Row)) (accepted : checkRows rows = true)
    (entry : Nat × Row) (present : entry ∈ rows) :
    checkRow false entry.1 entry.2 = true ∧ checkRow true entry.1 entry.2 = true := by
  have included := List.all_eq_true.mp accepted entry present
  simpa only [Bool.and_eq_true] using included

end Cryptopals.CompressionFixtureChecks
