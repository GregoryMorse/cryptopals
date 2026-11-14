import SchoofCounterSelectionWork
import CurveAuxiliaryCrtPrice

set_option autoImplicit false
set_option Elab.async false

/-! Count/width-only allowance for the actual stopping-controller budget.
The unused final input remains in the supplied generated input array; skip
and append paths both retain their source administrative fees. -/
namespace Cryptopals.CurveAuxiliarySelectionPrice

open SchoofCounterSelectionWork

def rowBudget (field bound : Nat) (odd : Bool) (bits width capacity : Nat) : Nat :=
  testBudget bits bound.size+candidateBudget field.size width odd capacity capacity+incrementBudget capacity+6

def uniformBudget (field bound : Nat) (odd : Bool) (length bits count width : Nat) : Nat :=
  length*rowBudget field bound odd (bits+length*width) width (count+length)+
    testBudget (bits+length*width) bound.size+1

theorem test_mono (a A b : Nat) (ha : a ≤ A) : testBudget a b ≤ testBudget A b := by
  unfold testBudget
  gcongr

theorem candidate_mono (field a c l A C L : Nat) (odd : Bool) (ha : a ≤ A) (hc : c ≤ C) (hl : l ≤ L) :
    candidateBudget field a odd c l ≤ candidateBudget field A odd C L := by
  have countBits := Nat.size_le_size hc
  have capacityBits := Nat.size_le_size hl
  unfold candidateBudget
  split <;> gcongr

theorem increment_mono (c C : Nat) (hc : c ≤ C) : incrementBudget c ≤ incrementBudget C := by
  have bits := Nat.size_le_size hc
  unfold incrementBudget
  gcongr

theorem row_mono (field bound : Nat) (odd : Bool) (b c B C width : Nat) (hb : b ≤ B) (hc : c ≤ C) :
    rowBudget field bound odd b width c ≤ rowBudget field bound odd B width C := by
  have test := test_mono b B bound.size hb
  have candidate := candidate_mono field.size width c c width C C odd (Nat.le_refl _) hc hc
  have increment := increment_mono c C hc
  unfold rowBudget
  omega

theorem budget_at_cap (field bound : Nat) (odd : Bool) (values : List Nat) (bits count width cap capacity : Nat)
    (bounded : ∀ q∈values, q.size ≤ width) (room : bits+(values.map Nat.size).sum ≤ cap)
    (slots : count+values.length ≤ capacity) :
    SchoofCounterSelectionWork.budget field bound odd values bits count ≤
      values.length*rowBudget field bound odd cap width capacity+testBudget cap bound.size+1 := by
  induction values generalizing bits count with
  | nil =>
      have paid := test_mono bits cap bound.size (by simpa only [List.map_nil,List.sum_nil,Nat.add_zero] using room)
      simp only [SchoofCounterSelectionWork.budget,List.length_nil,Nat.zero_mul,Nat.zero_add]
      omega
  | cons q rest ih =>
      have test := test_mono bits cap bound.size (by simp only [List.map_cons,List.sum_cons] at room; omega)
      have candidate := candidate_mono field.size q.size count (count+(q::rest).length) width capacity capacity odd
        (bounded q List.mem_cons_self) (by simp only [List.length_cons] at slots; omega) slots
      have increment := increment_mono count capacity (by simp only [List.length_cons] at slots; omega)
      have skipped := ih bits count (fun r member => bounded r (List.mem_cons_of_mem q member))
        (by simp only [List.map_cons,List.sum_cons] at room; omega) (by simp only [List.length_cons] at slots; omega)
      have appended := ih (bits+q.size) (count+1) (fun r member => bounded r (List.mem_cons_of_mem q member))
        (by simp only [List.map_cons,List.sum_cons] at room; omega) (by simp only [List.length_cons] at slots; omega)
      simp only [List.length_cons] at candidate
      simp only [SchoofCounterSelectionWork.budget,List.length_cons,Nat.add_mul,Nat.one_mul]
      split <;> unfold rowBudget at skipped appended ⊢ <;> omega

theorem uniform_mono (field bound : Nat) (odd : Bool) (a A bits count width : Nat) (length : a ≤ A) :
    uniformBudget field bound odd a bits count width ≤ uniformBudget field bound odd A bits count width := by
  have row := row_mono field bound odd (bits+a*width) (count+a) (bits+A*width) (count+A) width (by gcongr) (by omega)
  have rows := Nat.mul_le_mul length row
  have test := test_mono (bits+a*width) (bits+A*width) bound.size (by gcongr)
  unfold uniformBudget
  omega

theorem uniform_bound (field bound : Nat) (odd : Bool) (values : List Nat) (length bits count width : Nat)
    (within : values.length ≤ length) (bounded : ∀ q∈values, q.size ≤ width) :
    SchoofCounterSelectionWork.budget field bound odd values bits count ≤ uniformBudget field bound odd length bits count width := by
  have own := budget_at_cap field bound odd values bits count width (bits+values.length*width) (count+values.length) bounded
    (Nat.add_le_add_left (CurveAuxiliaryCrtPrice.size_sum_le values width bounded) bits) (Nat.le_refl _)
  exact own.trans (uniform_mono field bound odd values.length length bits count width within)

end Cryptopals.CurveAuxiliarySelectionPrice
