import SEACrtOrderingWork
import Mathlib.Data.List.Enum

set_option autoImplicit false
set_option Elab.async false

/-! Pending refinement indices. A temporary sort row stores its source
index in ell and shares the source candidate list; it is never passed to
CRT as a modulus. This representation erasure reuses the checked stable
sort while charging the native index/array reads separately. -/
namespace Cryptopals.SEAPendingIndexProgram

open SEAControllerFallback SchoofCrtStepWork

def ambiguous (entry : Observation × Nat) : Bool := decide (1 < entry.1.candidates.length)

def tagged (start : Nat) (observations : List Observation) : List Observation :=
  ((observations.zipIdx start).filter ambiguous).map (fun entry => ⟨entry.2, entry.1.candidates⟩)

structure Report where
  rows : List Observation
  comparisons : Nat
  work : Nat

def scan (capacity index : Nat) : List Observation → Report
  | [] => ⟨[], 0, charge index capacity+1⟩
  | item :: rest =>
      let later := scan capacity (index+1) rest
      let paid := charge index capacity + charge index 1 + charge item.candidates.length 1 + 6
      if 1 < item.candidates.length then
        ⟨⟨index, item.candidates⟩ :: later.rows, 0, paid+charge index 0+later.work+3⟩
      else ⟨later.rows, 0, paid+later.work+2⟩

def arrayReadBudget (capacity : Nat) : Nat := 4*(2*(capacity.size+2)+1)^2+4

def compute (verified : Bool) (observations : List Observation) : Report :=
  let selected := scan observations.length 0 observations
  if verified then ⟨selected.rows, 0, selected.work+2*observations.length+6⟩ else
    let ordered := SEACrtOrderingWork.sort observations.length selected.rows
    ⟨ordered.values, ordered.comparisons,
      selected.work+ordered.work+ordered.comparisons*arrayReadBudget observations.length+2*observations.length+8⟩

def indices (verified : Bool) (observations : List Observation) : List Nat :=
  (compute verified observations).rows.map (fun row => row.ell.toNat)

theorem scan_values (capacity index : Nat) (observations : List Observation) :
    (scan capacity index observations).rows = tagged index observations := by
  induction observations generalizing index with
  | nil => simp [scan, tagged]
  | cons item rest ih =>
      by_cases multiple : 1 < item.candidates.length <;> simp [scan, tagged, ambiguous, multiple, ih]

theorem tagged_length (start : Nat) (observations : List Observation) :
    (tagged start observations).length ≤ observations.length := by
  simpa only [tagged, List.length_map, List.length_zipIdx] using
    List.length_filter_le ambiguous (observations.zipIdx start)

theorem tagged_member (observations : List Observation) (row : Observation) :
    row ∈ tagged 0 observations ↔ ∃ (index : Nat) (item : Observation), observations[index]? = some item ∧
      1 < item.candidates.length ∧ row = (⟨(index : Int), item.candidates⟩ : Observation) := by
  constructor
  · intro member
    obtain ⟨⟨item, index⟩, selected, same⟩ := List.mem_map.mp member
    obtain ⟨original, multiple⟩ := List.mem_filter.mp selected
    exact ⟨index, item, List.mk_mem_zipIdx_iff_getElem?.mp original, of_decide_eq_true multiple, same.symm⟩
  · rintro ⟨index, item, found, multiple, rfl⟩
    exact List.mem_map.mpr ⟨(item, index),
      List.mem_filter.mpr ⟨List.mk_mem_zipIdx_iff_getElem?.mpr found, decide_eq_true multiple⟩, rfl⟩

theorem rows_perm (verified : Bool) (observations : List Observation) :
    (compute verified observations).rows.Perm (tagged 0 observations) := by
  cases verified with
  | false =>
      simpa only [compute, Bool.false_eq_true, ite_false, scan_values] using
        SEACrtOrderingWork.sort_perm observations.length (tagged 0 observations)
  | true => simp only [compute, ite_true, scan_values]; exact List.Perm.refl _

theorem returned_length (verified : Bool) (observations : List Observation) :
    (indices verified observations).length ≤ observations.length := by
  simpa only [indices, List.length_map, (rows_perm verified observations).length_eq] using tagged_length 0 observations

theorem verified_source_order (observations : List Observation) :
    indices true observations = ((observations.zipIdx).filter ambiguous).map Prod.snd := by
  simp only [indices, compute, ite_true, scan_values, tagged, List.map_map, Function.comp_def, Int.toNat_natCast]

end Cryptopals.SEAPendingIndexProgram
