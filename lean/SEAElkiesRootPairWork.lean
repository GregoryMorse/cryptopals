import SEAFieldScalarWork
import Mathlib.Data.List.Sort

set_option autoImplicit false
set_option Elab.async false

/-! Manual two-entry deduplication and increasing integer order. These are
the exact mathematical semantics of sorted({negative,positive}) and of
Distinct().Order(), including the one-entry repeated-root case. Hashing,
comparison and output copying receive conservative integer-work prices. -/
namespace Cryptopals.SEAElkiesRootPairWork

open SchoofCrtStepWork

def values (left right : Int) : List Int :=
  if left=right then [left] else if left<right then [left,right] else [right,left]

def cost (left right : Int) : Nat :=
  2*charge left 0+2*charge right 0+2*charge left right+12

def budget (bits : Nat) : Nat := 6*(2*bits+1)^2+12

theorem mem_values (left right value : Int) : value∈values left right ↔ value=left ∨ value=right := by
  unfold values
  split_ifs <;> simp_all [or_comm]

theorem length_bound (left right : Int) : (values left right).length≤2 := by
  unfold values
  split_ifs <;> simp

theorem nonempty (left right : Int) : values left right≠[] := by
  unfold values
  split_ifs <;> simp

theorem sorted (left right : Int) : (values left right).SortedLT := by
  apply List.Pairwise.sortedLT
  unfold values
  split_ifs <;> simp_all
  omega

theorem nodup (left right : Int) : (values left right).Nodup := (sorted left right).nodup

theorem equal_singleton (value : Int) : values value value=[value] := by
  simp only [values,ite_true]

theorem source_order_contract (left right : Int) (source : List Int)
    (ordered : source.SortedLT) (members : ∀ value,value∈source ↔ value=left ∨ value=right) :
    source=values left right := by
  apply List.Subset.antisymm_of_sortedLT (h₁ := ordered) (h₂ := sorted left right)
  · intro value member
    exact (mem_values left right value).mpr ((members value).mp member)
  · intro value member
    exact (members value).mpr ((mem_values left right value).mp member)

theorem canonical (p : Nat) (left right : Int)
    (hl : 0≤left ∧ left<p) (hr : 0≤right ∧ right<p) :
    SchoofCanonicalCoefficients.Canonical p (values left right) := by
  intro value member
  rcases (mem_values left right value).mp member with rfl|rfl
  · exact hl
  · exact hr

theorem bits (left right : Int) (bound : Nat)
    (hl : left.natAbs.size≤bound) (hr : right.natAbs.size≤bound) :
    SEASeriesReductionWork.Bounded (values left right) bound := by
  intro value member
  rcases (mem_values left right value).mp member with rfl|rfl
  · exact hl
  · exact hr

theorem complete_cost (left right : Int) (bits : Nat)
    (hl : left.natAbs.size≤bits) (hr : right.natAbs.size≤bits) : cost left right≤budget bits := by
  have a := charge_bound left 0 bits hl (by simp)
  have b := charge_bound right 0 bits hr (by simp)
  have c := charge_bound left right bits hl hr
  unfold cost budget
  omega

end Cryptopals.SEAElkiesRootPairWork
