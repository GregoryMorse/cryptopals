import HighestPivotInsertion
import HighestPivotSourceLoop
import BinaryInputPreparation

set_option autoImplicit false

/-! Complete highest-pivot dictionary scan and descending output. Inputs
are masked exactly as in the arbitrary-width helper. A word-sized input
already within the width gives the same route without a mask change. -/
namespace Cryptopals.HighestPivotScan

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.PackedMatrixSemantics
open Cryptopals.BinaryInputPreparation
open Cryptopals.HighestBitElimination
open Cryptopals.HighestPivotIndependence
open Cryptopals.HighestPivotReduction
open Cryptopals.HighestPivotInsertion

def step {width : Nat} (table : Table width) (input : Nat) : Table width :=
  let reduced := residue table (masked width input)
  if accept : reduced ≠ 0 ∧ reduced.log2 < width then
    insertRow table ⟨reduced.log2, accept.2⟩ reduced
  else table

theorem step_valid {width : Nat} (table : Table width) (valid : Valid table) (input : Nat) :
    Valid (step table input) := by
  dsimp only [step]
  split
  · exact insertion_valid table valid _ _ rfl
  · exact valid

theorem accept_iff_nonzero {width : Nat} (table : Table width) (valid : Valid table) (input : Nat) :
    (residue table (masked width input) ≠ 0 ∧ (residue table (masked width input)).log2 < width) ↔
      residue table (masked width input) ≠ 0 := by
  constructor
  · exact And.left
  · intro nonzero
    exact ⟨nonzero, highest_below _ _ nonzero
      (residue_bounded table valid _ (masked_bounded width input))⟩

theorem step_space {width : Nat} (table : Table width) (valid : Valid table) (input : Nat) :
    space (step table input) = space table ⊔ Submodule.span (ZMod 2) {unpackBits width input} := by
  dsimp only [step]
  split
  next accepted =>
    have settled := residue_settled table valid _ (masked_bounded width input)
    obtain ⟨inside, absent⟩ := settled.resolve_left accepted.1
    rw [insertion_space table _ absent,
      original_residue_same_extension table valid _ (masked_bounded width input), unpack_masked]
  next rejected =>
    have zero : residue table (masked width input) = 0 := by
      by_contra nonzero
      exact rejected ((accept_iff_nonzero table valid input).2 nonzero)
    have member := (residue_zero_iff_member table valid _ (masked_bounded width input)).1 zero
    rw [unpack_masked] at member
    exact (sup_eq_left.2 (Submodule.span_le.2 (by
      intro vector singleton
      change vector ∈ space table
      have same : vector = unpackBits width input := Set.mem_singleton_iff.1 singleton
      simpa only [same] using member))).symm

def scan {width : Nat} (table : Table width) : List Nat → Table width
  | [] => table
  | input :: rest => scan (step table input) rest

theorem scan_valid {width : Nat} (table : Table width) (valid : Valid table) (inputs : List Nat) :
    Valid (scan table inputs) := by
  induction inputs generalizing table with
  | nil => exact valid
  | cons input rest ih => exact ih (step table input) (step_valid table valid input)

def inputSpace (width : Nat) (inputs : List Nat) : Submodule (ZMod 2) (Fin width → ZMod 2) :=
  Submodule.span (ZMod 2) ((inputs.map (unpackBits width)).toFinset : Set (Fin width → ZMod 2))

theorem input_space_nil (width : Nat) : inputSpace width [] = ⊥ := by simp [inputSpace]

theorem input_space_cons (width input : Nat) (rest : List Nat) :
    inputSpace width (input :: rest) =
      Submodule.span (ZMod 2) {unpackBits width input} ⊔ inputSpace width rest := by
  simp only [inputSpace, List.map_cons, List.toFinset_cons, Finset.coe_insert,
    Submodule.span_insert]

theorem scan_space {width : Nat} (table : Table width) (valid : Valid table) (inputs : List Nat) :
    space (scan table inputs) = space table ⊔ inputSpace width inputs := by
  induction inputs generalizing table with
  | nil => rw [scan, input_space_nil, sup_bot_eq]
  | cons input rest ih =>
      rw [scan, ih _ (step_valid table valid input), step_space table valid,
        input_space_cons, sup_assoc]

def independentRows (width : Nat) (inputs : List Nat) : List Nat :=
  rows (scan (fun _ : Fin width => 0) inputs)

theorem complete_scan_span (width : Nat) (inputs : List Nat) :
    space (scan (fun _ : Fin width => 0) inputs) = inputSpace width inputs := by
  rw [scan_space _ (empty_valid width), empty_space, bot_sup_eq]

theorem complete_scan_independent (width : Nat) (inputs : List Nat) :
    LinearIndependent (ZMod 2) (fun index : Fin (keys (scan (fun _ : Fin width => 0) inputs)).length =>
      unpackBits width ((scan (fun _ : Fin width => 0) inputs)
        ((keys (scan (fun _ : Fin width => 0) inputs)).get index))) :=
  ordered_rows_independent _ (scan_valid _ (empty_valid width) inputs)

theorem complete_scan_rank (width : Nat) (inputs : List Nat) :
    (independentRows width inputs).length = Module.finrank (ZMod 2) (inputSpace width inputs) := by
  rw [← complete_scan_span width inputs, table_finrank _ (scan_valid _ (empty_valid width) inputs)]
  simp only [independentRows, rows, List.length_map]

theorem output_bounded (width : Nat) (inputs : List Nat) (row : Nat)
    (member : row ∈ independentRows width inputs) : row < 2 ^ width := by
  obtain ⟨key, _, rfl⟩ := List.mem_map.1 member
  exact table_bounded _ (scan_valid _ (empty_valid width) inputs) key

theorem output_length_le (width : Nat) (inputs : List Nat) :
    (independentRows width inputs).length ≤ width := by
  simpa only [independentRows, rows, List.length_map] using
    keys_length_le (scan (fun _ : Fin width => 0) inputs)

theorem mask_unchanged (width row : Nat) (bounded : row < 2 ^ width) : masked width row = row := by
  rw [masked_eq_mod, Nat.mod_eq_of_lt bounded]

theorem empty_input (width : Nat) : independentRows width [] = [] := by
  simp [independentRows, scan, rows, keys]

theorem zero_width (inputs : List Nat) : independentRows 0 inputs = [] := by
  simp [independentRows, rows, keys]

end Cryptopals.HighestPivotScan
