import SEAMatchingPreparationWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual on-demand right image and paid full-point lookup. Its
generated interface derives tables, scalar widths and key bounds from
the returned preparation; no ideal hash table or callback fee is supplied. -/
namespace Cryptopals.SEAMatchRightLookupWork

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback
open SEAPointBucketWork SEAMatchingPreparationWork SEAControllerExactCompletion

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (g2 : (curve (a : ZMod p) (b : ZMod p)).Point) (right : Int)
    (table : List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) : Report (List Int) :=
  let row := SEAMatchingTableWork.rightRow csharp p a b g2 right
  let found := find p row.value table
  ⟨found.value, row.work + found.work + 4⟩

def budget (p rightBits keys : Nat) : Nat :=
  SEAMatchingTableWork.rightRowBudget p rightBits + keys*(SEAGroupPointKeyWork.comparisonBudget p+3)+5

theorem computed_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (g2 : (curve (a : ZMod p) (b : ZMod p)).Point) (right : Int)
    (table : List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) :
    (compute csharp p a b g2 right table).value = lookup (right • g2) table := by
  simp only [compute, find_erasure, SEAMatchingTableWork.right_row_value]

theorem result_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (g2 : (curve (a : ZMod p) (b : ZMod p)).Point) (right : Int)
    (table : List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) :
    (compute csharp p a b g2 right table).value.length ≤ entries table := by
  rw [computed_value]
  exact lookup_length _ _

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (g2 : (curve (a : ZMod p) (b : ZMod p)).Point) (right : Int)
    (table : List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) (rightBits keys : Nat)
    (width : right.natAbs.size ≤ rightBits) (fits : table.length ≤ keys) :
    (compute csharp p a b g2 right table).work ≤ budget p rightBits keys := by
  have row := SEAMatchingTableWork.right_row_cost csharp p a b aCanonical bCanonical g2 right rightBits width
  have found := find_complete_cost p (SEAMatchingTableWork.rightRow csharp p a b g2 right).value table
  have length := Nat.mul_le_mul_right (SEAGroupPointKeyWork.comparisonBudget p+3) fits
  dsimp only [compute, budget]
  omega

theorem generated_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state)
    (right : Int) :
    (compute csharp p a b state.context.g2 right state.table).value =
      state.crt.lefts.filter (fun left => decide (right • state.context.g2 = state.context.q - left • state.context.g1)) := by
  rw [computed_value, returned_buckets csharp p a b point trace base observations limit state returned]

theorem generated_widths (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state)
    (right left : Int) (member : left ∈ (compute csharp p a b state.context.g2 right state.table).value) :
    left.natAbs.size ≤ state.crt.leftMod.size := by
  have crt := returned_crt csharp p a b point trace base observations limit state returned
  obtain ⟨_, _, widths, _⟩ := SEACrtMatchingWidths.returned_widths csharp trace base observations limit ready state.crt crt
  rw [generated_value csharp p a b point trace base observations limit state returned] at member
  exact widths left (List.mem_filter.mp member).1

theorem generated_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state)
    (right : Int) (member : right ∈ state.crt.rights) :
    (compute csharp p a b state.context.g2 right state.table).work ≤ budget p state.crt.rightMod.size limit := by
  have crt := returned_crt csharp p a b point trace base observations limit state returned
  obtain ⟨_, _, _, widths⟩ := SEACrtMatchingWidths.returned_widths csharp trace base observations limit ready state.crt crt
  have limits := returned_limits csharp p a b point trace base observations limit ready state returned
  exact complete_cost csharp p a b aCanonical bCanonical _ right state.table state.crt.rightMod.size limit
    (widths right member) limits.2.1

theorem generated_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state)
    (right : Int) : (compute csharp p a b state.context.g2 right state.table).value.length ≤ limit := by
  exact (result_length csharp p a b state.context.g2 right state.table).trans
    (returned_limits csharp p a b point trace base observations limit ready state returned).1

end Cryptopals.SEAMatchRightLookupWork
