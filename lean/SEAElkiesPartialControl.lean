import SEAElkiesPartialLayout

set_option autoImplicit false

/-! Actual nested partial guards and index movement. CSharp starts at dx/dy;
Python enumerates low indices and continues. Final CSharp comparisons use
max(limit, order), so excessive derivative orders are still charged. -/
namespace Cryptopals.SEAElkiesPartialControl

open SchoofCrtStepWork SEAElkiesPartialLayout

def cellCost (csharp : Bool) (dy length j : Nat) (coefficient : Int) : Nat :=
  if csharp then
    if j < dy then 0 else charge j length+charge coefficient 0+charge j 1+6
  else
    charge j dy+charge j 1+(if j < dy then 4 else charge coefficient 0+6)

def rowTerminal (csharp : Bool) (dy length j : Nat) : Nat :=
  if csharp then charge (max j dy : Nat) length+1 else 1

def rowLoop (csharp : Bool) (dy length : Nat) : Nat → List Int → Nat
  | j,[] => rowTerminal csharp dy length j
  | j,coefficient::rest => cellCost csharp dy length j coefficient+rowLoop csharp dy length (j+1) rest

def setup (csharp : Bool) (order : Nat) : Nat := if csharp then charge order 0+2 else 2

def rowCost (csharp : Bool) (dy : Nat) (row : List Int) : Nat :=
  setup csharp dy+rowLoop csharp dy row.length 0 row

def outerCost (csharp : Bool) (dx dy length i : Nat) (row : List Int) : Nat :=
  if csharp then
    if i < dx then 0 else charge i length+charge i 1+4+rowCost csharp dy row
  else
    charge i dx+charge i 1+4+(if i < dx then 0 else rowCost csharp dy row)

def rowsTerminal (csharp : Bool) (dx length i : Nat) : Nat :=
  if csharp then charge (max i dx : Nat) length+1 else 1

def rowsLoop (csharp : Bool) (dx dy length : Nat) : Nat → List (List Int) → Nat
  | i,[] => rowsTerminal csharp dx length i
  | i,row::rest => outerCost csharp dx dy length i row+rowsLoop csharp dx dy length (i+1) rest

def compute (csharp : Bool) (dx dy : Nat) (input : List (List Int)) : Nat :=
  setup csharp dx+rowsLoop csharp dx dy input.length 0 input

def indexLimit (rows columns dx dy : Nat) : Nat := rows+columns+dx+dy+2

def price (rows columns dx dy bits : Nat) : Nat :=
  (2*((indexLimit rows columns dx dy).size+bits+2)+1)^2

def rowBudget (columns q : Nat) : Nat := columns*(3*q+6)+2*q+5

def budget (rows columns dx dy bits : Nat) : Nat :=
  let q := price rows columns dx dy bits
  rows*(rowBudget columns q+2*q+4)+2*q+5

theorem scalar_charge (rows columns dx dy bits : Nat) (left right : Int)
    (hl : left.natAbs.size ≤ (indexLimit rows columns dx dy).size+bits+2)
    (hr : right.natAbs.size ≤ (indexLimit rows columns dx dy).size+bits+2) :
    charge left right ≤ price rows columns dx dy bits := charge_bound _ _ _ hl hr

theorem natural_bits (rows columns dx dy bits n : Nat) (within : n ≤ indexLimit rows columns dx dy) :
    (n : Int).natAbs.size ≤ (indexLimit rows columns dx dy).size+bits+2 := by
  simp only [Int.natAbs_natCast]
  exact (Nat.size_le_size within).trans (by omega)

theorem one_bits (rows columns dx dy bits : Nat) :
    (1 : Int).natAbs.size ≤ (indexLimit rows columns dx dy).size+bits+2 := by
  have one : (1 : Int).natAbs.size=1 := by decide
  rw [one]
  omega

theorem cell_cost_bound (csharp : Bool) (rows columns dx dy bits length j : Nat) (coefficient : Int)
    (hl : length ≤ columns) (hj : j ≤ columns) (bounded : coefficient.natAbs.size ≤ bits) :
    cellCost csharp dy length j coefficient ≤ 3*price rows columns dx dy bits+6 := by
  have jb := natural_bits rows columns dx dy bits j (by unfold indexLimit; omega)
  have lb := natural_bits rows columns dx dy bits length (by unfold indexLimit; omega)
  have db := natural_bits rows columns dx dy bits dy (by unfold indexLimit; omega)
  have cb := bounded.trans (show bits ≤ (indexLimit rows columns dx dy).size+bits+2 by omega)
  have zb : (0 : Int).natAbs.size ≤ (indexLimit rows columns dx dy).size+bits+2 := by simp
  have condition := scalar_charge rows columns dx dy bits j length jb lb
  have skipped := scalar_charge rows columns dx dy bits j dy jb db
  have coefficientTest := scalar_charge rows columns dx dy bits coefficient 0 cb zb
  have increment := scalar_charge rows columns dx dy bits j 1 jb (one_bits rows columns dx dy bits)
  unfold cellCost
  cases csharp <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;> split <;> omega

theorem setup_bound (csharp : Bool) (rows columns dx dy bits order : Nat)
    (within : order ≤ indexLimit rows columns dx dy) :
    setup csharp order ≤ price rows columns dx dy bits+2 := by
  have first := scalar_charge rows columns dx dy bits order 0 (natural_bits rows columns dx dy bits order within) (by simp)
  cases csharp <;> simp only [setup,Bool.false_eq_true,ite_false,ite_true] <;> omega

theorem row_terminal_bound (csharp : Bool) (rows columns dx dy bits length j : Nat)
    (hl : length ≤ columns) (hj : j ≤ columns) :
    rowTerminal csharp dy length j ≤ price rows columns dx dy bits+1 := by
  have maxBound : max j dy ≤ indexLimit rows columns dx dy := by unfold indexLimit; omega
  have condition := scalar_charge rows columns dx dy bits (max j dy : Nat) length
    (natural_bits rows columns dx dy bits _ maxBound)
    (natural_bits rows columns dx dy bits length (by unfold indexLimit; omega))
  cases csharp <;> simp only [rowTerminal,Bool.false_eq_true,ite_false,ite_true] <;> omega

theorem row_loop_bound (csharp : Bool) (rows columns dx dy bits length j : Nat) (values : List Int)
    (hl : length ≤ columns) (aligned : j+values.length=length)
    (bounded : ∀ coefficient∈values,coefficient.natAbs.size ≤ bits) :
    rowLoop csharp dy length j values ≤ values.length*(3*price rows columns dx dy bits+6)+price rows columns dx dy bits+1 := by
  induction values generalizing j with
  | nil => simpa only [rowLoop,List.length_nil,Nat.zero_mul,Nat.zero_add] using row_terminal_bound csharp rows columns dx dy bits length j hl (by omega)
  | cons coefficient rest ih =>
      have first := cell_cost_bound csharp rows columns dx dy bits length j coefficient hl (by simp only [List.length_cons] at aligned; omega)
        (bounded coefficient List.mem_cons_self)
      have later := ih (j+1) (by simp only [List.length_cons] at aligned; omega)
        (fun c member => bounded c (List.mem_cons_of_mem coefficient member))
      simp only [rowLoop,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem row_cost_bound (csharp : Bool) (rows columns dx dy bits : Nat) (row : List Int)
    (width : row.length ≤ columns) (bounded : ∀ coefficient∈row,coefficient.natAbs.size ≤ bits) :
    rowCost csharp dy row ≤ rowBudget columns (price rows columns dx dy bits) := by
  have first := setup_bound csharp rows columns dx dy bits dy (by unfold indexLimit; omega)
  have body := row_loop_bound csharp rows columns dx dy bits row.length 0 row width (by omega) bounded
  have capacity := Nat.mul_le_mul_right (3*price rows columns dx dy bits+6) width
  unfold rowCost rowBudget
  omega

theorem outer_cost_bound (csharp : Bool) (rows columns dx dy bits length i : Nat) (row : List Int)
    (hl : length ≤ rows) (hi : i ≤ rows) (width : row.length ≤ columns)
    (bounded : ∀ coefficient∈row,coefficient.natAbs.size ≤ bits) :
    outerCost csharp dx dy length i row ≤ rowBudget columns (price rows columns dx dy bits)+2*price rows columns dx dy bits+4 := by
  have ib := natural_bits rows columns dx dy bits i (by unfold indexLimit; omega)
  have lb := natural_bits rows columns dx dy bits length (by unfold indexLimit; omega)
  have db := natural_bits rows columns dx dy bits dx (by unfold indexLimit; omega)
  have condition := scalar_charge rows columns dx dy bits i length ib lb
  have skipped := scalar_charge rows columns dx dy bits i dx ib db
  have increment := scalar_charge rows columns dx dy bits i 1 ib (one_bits rows columns dx dy bits)
  have body := row_cost_bound csharp rows columns dx dy bits row width bounded
  unfold outerCost
  cases csharp <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;> split <;> omega

theorem rows_terminal_bound (csharp : Bool) (rows columns dx dy bits length i : Nat)
    (hl : length ≤ rows) (hi : i ≤ rows) :
    rowsTerminal csharp dx length i ≤ price rows columns dx dy bits+1 := by
  have condition := scalar_charge rows columns dx dy bits (max i dx : Nat) length
    (natural_bits rows columns dx dy bits _ (by unfold indexLimit; omega))
    (natural_bits rows columns dx dy bits _ (by unfold indexLimit; omega))
  cases csharp <;> simp only [rowsTerminal,Bool.false_eq_true,ite_false,ite_true] <;> omega

theorem rows_loop_bound (csharp : Bool) (rows columns dx dy bits length i : Nat) (input : List (List Int))
    (hl : length ≤ rows) (aligned : i+input.length=length) (bounded : InputBounded input columns bits) :
    rowsLoop csharp dx dy length i input ≤
      input.length*(rowBudget columns (price rows columns dx dy bits)+2*price rows columns dx dy bits+4)+price rows columns dx dy bits+1 := by
  induction input generalizing i with
  | nil => simpa only [rowsLoop,List.length_nil,Nat.zero_mul,Nat.zero_add] using rows_terminal_bound csharp rows columns dx dy bits length i hl (by omega)
  | cons row rest ih =>
      have head := bounded row List.mem_cons_self
      have first := outer_cost_bound csharp rows columns dx dy bits length i row hl (by simp only [List.length_cons] at aligned; omega) head.1 head.2
      have later := ih (i+1) (by simp only [List.length_cons] at aligned; omega)
        (fun r member => bounded r (List.mem_cons_of_mem row member))
      simp only [rowsLoop,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem complete_cost (csharp : Bool) (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : InputBounded input columns bits) :
    compute csharp dx dy input ≤ budget input.length columns dx dy bits := by
  have first := setup_bound csharp input.length columns dx dy bits dx (by unfold indexLimit; omega)
  have body := rows_loop_bound csharp input.length columns dx dy bits input.length 0 input (Nat.le_refl _) (by omega) bounded
  unfold compute budget
  dsimp only
  omega

end Cryptopals.SEAElkiesPartialControl
