import SEAElkiesFallingWork

set_option autoImplicit false

/-! Both unreduced coefficient loops of a sparse partial. The second loop
receives the actual first loop's returned coefficient. Budgets and heights
depend on the incoming coefficient and original row/column dimensions. -/
namespace Cryptopals.SEAElkiesMonomialScale

open SchoofCrtStepWork

def value (coefficient : Int) (i j dx dy : Nat) : Int :=
  coefficient*(i.descFactorial dx : Nat)*(j.descFactorial dy : Nat)

def height (inputBits rows columns dx dy : Nat) : Nat :=
  inputBits+dx*rows.size+dy*columns.size

def compute (coefficient : Int) (i j dx dy : Nat) : SEAElkiesFallingWork.Report :=
  let first := SEAElkiesFallingWork.compute i dx coefficient
  let second := SEAElkiesFallingWork.compute j dy first.value
  ⟨second.value,first.work+second.work,first.multiplications+second.multiplications⟩

def budget (inputBits rows columns dx dy : Nat) : Nat :=
  SEAElkiesFallingWork.budget rows inputBits dx+
    SEAElkiesFallingWork.budget columns (inputBits+dx*rows.size) dy

theorem value_erasure (coefficient : Int) (i j dx dy : Nat) :
    (compute coefficient i j dx dy).value = value coefficient i j dx dy := by
  change (SEAElkiesFallingWork.compute j dy (SEAElkiesFallingWork.compute i dx coefficient).value).value = _
  rw [SEAElkiesFallingWork.compute_value,SEAElkiesFallingWork.compute_value]
  rfl

theorem first_prefix_bits (coefficient : Int) (i rows dx inputBits : Nat)
    (hi : i ≤ rows) (hd : dx ≤ rows) (bounded : coefficient.natAbs.size ≤ inputBits) :
    (SEAElkiesFallingWork.compute i dx coefficient).value.natAbs.size ≤ inputBits+dx*rows.size :=
  SEAElkiesFallingWork.compute_bits i dx rows inputBits coefficient hi hd bounded

theorem value_bits (coefficient : Int) (i j dx dy rows columns inputBits : Nat)
    (hi : i ≤ rows) (hj : j ≤ columns) (hx : dx ≤ rows) (hy : dy ≤ columns)
    (bounded : coefficient.natAbs.size ≤ inputBits) :
    (compute coefficient i j dx dy).value.natAbs.size ≤ height inputBits rows columns dx dy := by
  have first := first_prefix_bits coefficient i rows dx inputBits hi hx bounded
  exact SEAElkiesFallingWork.compute_bits j dy columns (inputBits+dx*rows.size) _ hj hy first

theorem complete_cost (coefficient : Int) (i j dx dy rows columns inputBits : Nat)
    (hi : i ≤ rows) (hj : j ≤ columns) (hx : dx ≤ rows) (hy : dy ≤ columns)
    (bounded : coefficient.natAbs.size ≤ inputBits) :
    (compute coefficient i j dx dy).work ≤ budget inputBits rows columns dx dy := by
  have firstBits := first_prefix_bits coefficient i rows dx inputBits hi hx bounded
  have first := SEAElkiesFallingWork.complete_cost i dx rows inputBits coefficient hi hx bounded
  have second := SEAElkiesFallingWork.complete_cost j dy columns (inputBits+dx*rows.size)
    (SEAElkiesFallingWork.compute i dx coefficient).value hj hy firstBits
  change (SEAElkiesFallingWork.compute i dx coefficient).work+
    (SEAElkiesFallingWork.compute j dy (SEAElkiesFallingWork.compute i dx coefficient).value).work ≤ _
  unfold budget
  omega

theorem multiplications_exact (coefficient : Int) (i j dx dy : Nat) :
    (compute coefficient i j dx dy).multiplications=dx+dy := by
  change (SEAElkiesFallingWork.compute i dx coefficient).multiplications+
    (SEAElkiesFallingWork.compute j dy (SEAElkiesFallingWork.compute i dx coefficient).value).multiplications = _
  rw [SEAElkiesFallingWork.compute_counts,SEAElkiesFallingWork.compute_counts]

theorem zero_coefficient (i j dx dy : Nat) : value 0 i j dx dy=0 := by simp [value]

theorem x_order_too_large (coefficient : Int) (i j dx dy : Nat) (beyond : i < dx) :
    value coefficient i j dx dy=0 := by
  simp only [value,Nat.descFactorial_of_lt beyond,Nat.cast_zero,mul_zero,zero_mul]

theorem y_order_too_large (coefficient : Int) (i j dx dy : Nat) (beyond : j < dy) :
    value coefficient i j dx dy=0 := by
  simp only [value,Nat.descFactorial_of_lt beyond,Nat.cast_zero,mul_zero]

theorem zeroth_orders (coefficient : Int) (i j : Nat) : value coefficient i j 0 0=coefficient := by
  simp only [value,Nat.descFactorial_zero,Nat.cast_one,mul_one]

theorem x_order_succ (coefficient : Int) (i j dx dy : Nat) :
    value coefficient i j (dx+1) dy=value coefficient i j dx dy*(i-dx : Nat) := by
  simp only [value,Nat.descFactorial_succ,Nat.cast_mul]
  ring

theorem y_order_succ (coefficient : Int) (i j dx dy : Nat) :
    value coefficient i j dx (dy+1)=value coefficient i j dx dy*(j-dy : Nat) := by
  simp only [value,Nat.descFactorial_succ,Nat.cast_mul]
  ring

theorem height_mono (rows columns dx dy left right : Nat) (le : left ≤ right) :
    height left rows columns dx dy ≤ height right rows columns dx dy := by unfold height; omega

end Cryptopals.SEAElkiesMonomialScale
