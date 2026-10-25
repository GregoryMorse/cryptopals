import HighestBitElimination
import Mathlib.LinearAlgebra.Dimension.OrzechProperty

set_option autoImplicit false

/-! Distinct highest-bit positions imply binary independence. The proof
isolates the largest position with a nonzero coefficient; no enumeration
of all binary combinations is needed. -/
namespace Cryptopals.HighestPivotIndependence

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.HighestBitElimination

theorem highest_family_independent {ι : Type*} [Fintype ι]
    (width : Nat) (values : ι → Nat)
    (nonzero : ∀ index, values index ≠ 0)
    (bounded : ∀ index, values index < 2 ^ width)
    (distinct : Function.Injective (fun index => (values index).log2)) :
    LinearIndependent (ZMod 2) (fun index => unpackBits width (values index)) := by
  classical
  apply Fintype.linearIndependent_iff.2
  intro coefficients vanishes
  by_contra notZero
  obtain ⟨witness, activeWitness⟩ : ∃ index, coefficients index ≠ 0 := by
    simpa only [not_forall] using notZero
  let active := Finset.univ.filter (fun index => coefficients index ≠ 0)
  let positions := active.image (fun index => (values index).log2)
  have occupied : positions.Nonempty :=
    ⟨(values witness).log2, Finset.mem_image.mpr
      ⟨witness, Finset.mem_filter.mpr ⟨Finset.mem_univ _, activeWitness⟩, rfl⟩⟩
  obtain ⟨chosen, chosenActive, chosenMax⟩ :=
    Finset.mem_image.mp (Finset.max'_mem positions occupied)
  have chosenNZ : coefficients chosen ≠ 0 := (Finset.mem_filter.mp chosenActive).2
  let bit : Fin width :=
    ⟨(values chosen).log2, highest_below _ _ (nonzero chosen) (bounded chosen)⟩
  have isolated : ∀ index, index ≠ chosen →
      coefficients index * unpackBits width (values index) bit = 0 := by
    intro index different
    by_cases coefficientZero : coefficients index = 0
    · rw [coefficientZero, zero_mul]
    · have atMost : (values index).log2 ≤ (values chosen).log2 := by
        rw [chosenMax]
        exact Finset.le_max' positions _ (Finset.mem_image.mpr
          ⟨index, Finset.mem_filter.mpr ⟨Finset.mem_univ _, coefficientZero⟩, rfl⟩)
      have strict : (values index).log2 < (values chosen).log2 :=
        lt_of_le_of_ne atMost (fun equal => different (distinct equal))
      simp only [unpackBits, bit, above_highest_zero _ _ strict, Bool.false_eq_true,
        ite_false, mul_zero]
  have atBit := congrFun vanishes bit
  simp only [Finset.sum_apply, Pi.smul_apply, smul_eq_mul, Pi.zero_apply] at atBit
  rw [Finset.sum_eq_single chosen (fun index _ different => isolated index different)
    (by simp)] at atBit
  have setBit : unpackBits width (values chosen) bit = 1 := by
    simp only [unpackBits, bit, highest_set _ (nonzero chosen), ite_true]
  rw [setBit, mul_one] at atBit
  exact chosenNZ atBit

abbrev Table (width : Nat) := Fin width → Nat

def Valid {width : Nat} (table : Table width) : Prop :=
  ∀ pivot, table pivot ≠ 0 → (table pivot).log2 = pivot.val

def keys {width : Nat} (table : Table width) : List (Fin width) :=
  ((List.finRange width).filter (fun pivot => decide (table pivot ≠ 0))).reverse

def rows {width : Nat} (table : Table width) : List Nat := (keys table).map table

def space {width : Nat} (table : Table width) : Submodule (ZMod 2) (Fin width → ZMod 2) :=
  Submodule.span (ZMod 2) (Set.range (fun pivot : {p : Fin width // table p ≠ 0} =>
    unpackBits width (table pivot)))

theorem keys_mem_iff {width : Nat} (table : Table width) (pivot : Fin width) :
    pivot ∈ keys table ↔ table pivot ≠ 0 := by simp [keys]

theorem keys_nodup {width : Nat} (table : Table width) : (keys table).Nodup := by
  simpa only [keys, List.nodup_reverse] using
    (List.nodup_finRange width).filter (fun pivot => decide (table pivot ≠ 0))

theorem keys_length_le {width : Nat} (table : Table width) : (keys table).length ≤ width := by
  simpa only [keys, List.length_reverse, List.length_finRange] using
    (List.filter_sublist (p := fun pivot : Fin width => decide (table pivot ≠ 0))
      (l := List.finRange width)).length_le

theorem table_bounded {width : Nat} (table : Table width) (valid : Valid table)
    (pivot : Fin width) : table pivot < 2 ^ width := by
  by_cases nonzero : table pivot ≠ 0
  · exact (Nat.log2_lt nonzero).1 (by rw [valid pivot nonzero]; exact pivot.isLt)
  · have zero : table pivot = 0 := by simpa using nonzero
    rw [zero]
    positivity

theorem table_independent {width : Nat} (table : Table width) (valid : Valid table) :
    LinearIndependent (ZMod 2) (fun pivot : {p : Fin width // table p ≠ 0} =>
      unpackBits width (table pivot)) := by
  apply highest_family_independent width (fun pivot : {p : Fin width // table p ≠ 0} => table pivot)
    (fun pivot => pivot.property)
    (fun pivot => table_bounded table valid pivot)
  intro left right same
  apply Subtype.ext
  apply Fin.ext
  simpa only [valid left left.property, valid right right.property] using same

theorem ordered_rows_independent {width : Nat} (table : Table width) (valid : Valid table) :
    LinearIndependent (ZMod 2) (fun index : Fin (keys table).length =>
      unpackBits width (table ((keys table).get index))) := by
  apply (table_independent table valid).comp
    (fun index => ⟨(keys table).get index,
      (keys_mem_iff table _).1 (List.get_mem _ _)⟩)
  intro left right same
  exact (keys_nodup table).injective_get (congrArg Subtype.val same)

theorem ordered_rows_span {width : Nat} (table : Table width) :
    Submodule.span (ZMod 2) (Set.range (fun index : Fin (keys table).length =>
      unpackBits width (table ((keys table).get index)))) = space table := by
  congr 1
  ext vector
  constructor
  · rintro ⟨index, rfl⟩
    exact ⟨⟨(keys table).get index, (keys_mem_iff table _).1 (List.get_mem _ _)⟩, rfl⟩
  · rintro ⟨pivot, rfl⟩
    obtain ⟨index, same⟩ := List.mem_iff_get.mp ((keys_mem_iff table pivot).2 pivot.property)
    exact ⟨index, by change unpackBits width (table ((keys table).get index)) = _; rw [same]⟩

theorem table_finrank {width : Nat} (table : Table width) (valid : Valid table) :
    Module.finrank (ZMod 2) (space table) = (keys table).length := by
  rw [← ordered_rows_span table, finrank_span_eq_card (ordered_rows_independent table valid)]
  simp

theorem member_space {width : Nat} (table : Table width) (pivot : Fin width) :
    unpackBits width (table pivot) ∈ space table := by
  by_cases nonzero : table pivot ≠ 0
  · exact Submodule.subset_span ⟨⟨pivot, nonzero⟩, rfl⟩
  · have zero : table pivot = 0 := by simpa using nonzero
    rw [zero, Cryptopals.PackedMatrixSemantics.unpack_zero]
    exact (space table).zero_mem

end Cryptopals.HighestPivotIndependence
