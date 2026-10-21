import GCM64ShiftScan

set_option autoImplicit false

/-! The hosts build 128 separate 128-bit rows for a selected ciphertext edit.
Python removes the low set selector bit and XORs its cached row vector into
the accumulator. C# visits the same bits by right-shifting its selector.
This file transports both row-building routes to the already verified packed
effect, one output row at a time. -/
namespace Cryptopals.GCM64RowAssembly

open Cryptopals.GCM64SelectedEffect
open Cryptopals.GCM64ShiftScan

def selectedRowStep {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width)
    (rows : Fin count → BitVec output) (index : Fin width) :
    Fin count → BitVec output :=
  fun row => rows row ^^^
    (if selection.getLsbD index.val then basis index row else 0)

/-- The bounded C# row loop, with one update of every row at each bit index. -/
def scanRows {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width) : Fin count → BitVec output :=
  (List.finRange width).foldl
    (selectedRowStep basis selection) (fun _ => 0)

private theorem foldRows_row {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width)
    (items : List (Fin width))
    (initial : Fin count → BitVec output) (row : Fin count) :
    (items.foldl (selectedRowStep basis selection) initial) row =
      initial row ^^^
        selectedXor (fun index => basis index row) selection items := by
  induction items generalizing initial with
  | nil => simp [selectedXor]
  | cons index rest ih =>
      simp only [List.foldl_cons, selectedXor]
      rw [ih]
      simp only [selectedRowStep]
      ac_rfl

/-- The actual row-accumulation loop agrees, at every row, with the
    selected-bit fold. This includes the all-zero selector. -/
theorem scanRows_row {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width) (row : Fin count) :
    scanRows basis selection row =
      selectedXor (fun index => basis index row)
        selection (List.finRange width) := by
  simpa [scanRows] using
    foldRows_row basis selection (List.finRange width) (fun _ => 0) row

/-- The Python lowbit loop updates precisely the same output row. -/
def lowbitRows {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width) : Fin count → BitVec output :=
  fun row => xorSelectedLowbit (fun index => basis index row) selection

theorem lowbitRows_eq_scanRows {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width) :
    lowbitRows basis selection = scanRows basis selection := by
  funext row
  rw [lowbitRows, xorSelectedLowbit_eq_fold, scanRows_row]

/-- Model the literal C# `tweak.IsEven` predicate on the shifted state. -/
def shiftedRowStep {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width)
    (rows : Fin count → BitVec output) (index : Fin width) :
    Fin count → BitVec output :=
  fun row => rows row ^^^
    (if (remainingAfter selection index.val).getLsbD 0
      then basis index row else 0)

def shiftedRows {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width) : Fin count → BitVec output :=
  (List.finRange width).foldl
    (shiftedRowStep basis selection) (fun _ => 0)

theorem shiftedRows_eq_scanRows {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width) :
    shiftedRows basis selection = scanRows basis selection := by
  have sameStep : shiftedRowStep basis selection =
      selectedRowStep basis selection := by
    funext rows index row
    simp [shiftedRowStep, selectedRowStep, remainingAfter_bit]
  simp [shiftedRows, scanRows, sameStep]

/-- Python and C# assemble identical cached row arrays for every selector,
    not just for the published recovery fixture. -/
theorem hostRows_agree {width count output : Nat}
    (basis : Fin width → Fin count → BitVec output)
    (selection : BitVec width) :
    lowbitRows basis selection = shiftedRows basis selection := by
  rw [lowbitRows_eq_scanRows, shiftedRows_eq_scanRows]

end Cryptopals.GCM64RowAssembly
