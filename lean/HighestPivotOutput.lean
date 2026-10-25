import HighestPivotPairedSelector
import Mathlib.Data.List.Sort

set_option autoImplicit false

/-! Exact descending order, list-shaped output, and a whole-scan work
bound for the highest-pivot helper. -/
namespace Cryptopals.HighestPivotOutput

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.HighestBitElimination
open Cryptopals.HighestPivotIndependence
open Cryptopals.HighestPivotReduction
open Cryptopals.HighestPivotInsertion
open Cryptopals.HighestPivotScan
open Cryptopals.BinaryInputPreparation

theorem keys_descending {width : Nat} (table : Table width) :
    (keys table).Pairwise (fun left right => right.val < left.val) := by
  have increasing := (List.sortedLT_finRange width).pairwise.filter
    (fun pivot => decide (table pivot ≠ 0))
  exact increasing.reverse

theorem rows_descending {width : Nat} (table : Table width) (valid : Valid table) :
    (rows table).Pairwise (fun left right => right.log2 < left.log2) := by
  rw [rows, List.pairwise_map]
  apply (keys_descending table).imp_of_mem
  intro left right leftMem rightMem order
  rw [valid left ((keys_mem_iff table left).1 leftMem),
    valid right ((keys_mem_iff table right).1 rightMem)]
  exact order

theorem output_descending (width : Nat) (inputs : List Nat) :
    (independentRows width inputs).Pairwise (fun left right => right.log2 < left.log2) :=
  rows_descending _ (scan_valid _ (empty_valid width) inputs)

theorem output_nonzero (width : Nat) (inputs : List Nat) (row : Nat)
    (member : row ∈ independentRows width inputs) : row ≠ 0 := by
  obtain ⟨key, keyMem, equality⟩ := List.mem_map.1 member
  exact equality ▸ (keys_mem_iff _ key).1 keyMem

theorem output_family (width : Nat) (inputs : List Nat) :
    (fun index : Fin (independentRows width inputs).length =>
      unpackBits width ((independentRows width inputs).get index)) =
      fun index => unpackBits width ((scan (fun _ : Fin width => 0) inputs)
        ((keys (scan (fun _ : Fin width => 0) inputs)).get
          (Fin.cast (by simp [independentRows, rows]) index))) := by
  funext index
  let result := scan (fun _ : Fin width => 0) inputs
  have indexBound : index.val < (keys result).length := by
    simpa only [independentRows, rows, List.length_map] using index.isLt
  change unpackBits width (((keys result).map result)[index.val]) =
    unpackBits width (result ((keys result)[index.val]'indexBound))
  rw [List.getElem_map]

theorem output_independent (width : Nat) (inputs : List Nat) :
    LinearIndependent (ZMod 2) (fun index : Fin (independentRows width inputs).length =>
      unpackBits width ((independentRows width inputs).get index)) := by
  rw [output_family]
  exact (complete_scan_independent width inputs).comp _ (Fin.cast_injective _)

theorem output_span (width : Nat) (inputs : List Nat) :
    inputSpace width (independentRows width inputs) = inputSpace width inputs := by
  have rangeEq : Set.range (fun index : Fin (keys (scan (fun _ : Fin width => 0) inputs)).length =>
        unpackBits width ((scan (fun _ : Fin width => 0) inputs)
          ((keys (scan (fun _ : Fin width => 0) inputs)).get index))) =
      (((independentRows width inputs).map (unpackBits width)).toFinset : Set (Fin width → ZMod 2)) := by
    ext vector
    simp only [Set.mem_range, Finset.mem_coe, List.mem_toFinset,
      independentRows, rows, List.map_map, List.mem_map, Function.comp_apply]
    constructor
    · rintro ⟨index, rfl⟩
      exact ⟨_, List.get_mem _ _, rfl⟩
    · rintro ⟨key, member, rfl⟩
      obtain ⟨index, rfl⟩ := List.mem_iff_get.1 member
      exact ⟨index, rfl⟩
  rw [inputSpace, ← rangeEq, ordered_rows_span, complete_scan_span]

def scanWork {width : Nat} (table : Table width) : List Nat → Nat
  | [] => 0
  | input :: rest =>
      (reduce table width (masked width input)).2 + scanWork (step table input) rest

theorem scan_xor_work {width : Nat} (table : Table width) (valid : Valid table) (inputs : List Nat) :
    scanWork table inputs ≤ inputs.length * width := by
  induction inputs generalizing table with
  | nil => simp [scanWork]
  | cons input rest ih =>
      have localBound := xor_count_le_width table valid _ (masked_bounded width input)
      have restBound := ih (step table input) (step_valid table valid input)
      simp only [scanWork, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem complete_helper (width : Nat) (inputs : List Nat) :
    LinearIndependent (ZMod 2) (fun index : Fin (independentRows width inputs).length =>
      unpackBits width ((independentRows width inputs).get index)) ∧
      inputSpace width (independentRows width inputs) = inputSpace width inputs ∧
      (independentRows width inputs).length = Module.finrank (ZMod 2) (inputSpace width inputs) ∧
      scanWork (fun _ : Fin width => 0) inputs ≤ inputs.length * width :=
  ⟨output_independent width inputs, output_span width inputs,
    complete_scan_rank width inputs, scan_xor_work _ (empty_valid width) inputs⟩

end Cryptopals.HighestPivotOutput
