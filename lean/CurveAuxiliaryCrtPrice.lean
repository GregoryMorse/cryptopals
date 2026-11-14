import SchoofCrtLoopWork

set_option autoImplicit false
set_option Elab.async false

/-! Monotone finite CRT prices for actual auxiliary lists. The accumulator
width grows along the source loop; a uniform envelope must pay that growth,
not reuse the original input width at every step. R9.1's generated-list
producers supply the count and per-auxiliary widths to these inequalities. -/
namespace Cryptopals.CurveAuxiliaryCrtPrice

def rowBudget (bits width : Nat) : Nat :=
  (2*width+1)^2+3+SchoofCrtInverseWork.budget bits width+SchoofCrtStepWork.budget bits width+8

def uniformBudget (count bits width : Nat) : Nat := count*rowBudget (bits+count*width) width+1

theorem inverse_mono (a b c d : Nat) (value : a≤c) (modulus : b≤d) :
    SchoofCrtInverseWork.budget a b≤SchoofCrtInverseWork.budget c d := by
  unfold SchoofCrtInverseWork.budget EuclidInverseWork.budget EuclidInverseWork.roundBudget
  gcongr

theorem arithmetic_mono (a b c d : Nat) (value : a≤c) (modulus : b≤d) :
    SchoofCrtStepWork.budget a b≤SchoofCrtStepWork.budget c d := by
  unfold SchoofCrtStepWork.budget
  gcongr

theorem row_mono (a b c d : Nat) (value : a≤c) (modulus : b≤d) : rowBudget a b≤rowBudget c d := by
  have inverse := inverse_mono a b c d value modulus
  have arithmetic := arithmetic_mono a b c d value modulus
  have guard : (2*b+1)^2≤(2*d+1)^2 := by gcongr
  unfold rowBudget
  omega

theorem size_sum_le (values : List Nat) (width : Nat) (bounded : ∀ q∈values, q.size≤width) :
    (values.map Nat.size).sum≤values.length*width := by
  induction values with
  | nil => simp only [List.map_nil,List.sum_nil,List.length_nil,Nat.zero_mul,le_refl]
  | cons q rest ih =>
      have first := bounded q List.mem_cons_self
      have later := ih (fun r member => bounded r (List.mem_cons_of_mem q member))
      simp only [List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem moduli_at_cap (values : List Nat) (bits width cap : Nat)
    (bounded : ∀ q∈values, q.size≤width) (room : bits+(values.map Nat.size).sum≤cap) :
    SchoofCrtLoopWork.moduliBudget values bits≤values.length*rowBudget cap width+1 := by
  induction values generalizing bits with
  | nil => simp only [SchoofCrtLoopWork.moduliBudget,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons q rest ih =>
      have first := row_mono bits q.size cap width (by simp only [List.map_cons,List.sum_cons] at room; omega)
        (bounded q List.mem_cons_self)
      have later := ih (bits+q.size) (fun r member => bounded r (List.mem_cons_of_mem q member))
        (by simp only [List.map_cons,List.sum_cons] at room; omega)
      simp only [SchoofCrtLoopWork.moduliBudget,List.length_cons,Nat.add_mul,Nat.one_mul]
      unfold rowBudget at first later ⊢
      omega

theorem uniform_mono (a b c d e f : Nat) (count : a≤d) (bits : b≤e) (width : c≤f) :
    uniformBudget a b c≤uniformBudget d e f := by
  have row := row_mono (b+a*c) c (e+d*f) f (by gcongr) width
  unfold uniformBudget
  exact Nat.add_le_add_right (Nat.mul_le_mul count row) 1

theorem uniform_moduli_budget (values : List Nat) (bits width : Nat)
    (bounded : ∀ q∈values, q.size≤width) :
    SchoofCrtLoopWork.moduliBudget values bits≤uniformBudget values.length bits width :=
  moduli_at_cap values bits width (bits+values.length*width) bounded
    (Nat.add_le_add_left (size_sum_le values width bounded) bits)

theorem bounded_count_budget (values : List Nat) (count bits width : Nat)
    (length : values.length≤count) (bounded : ∀ q∈values, q.size≤width) :
    SchoofCrtLoopWork.moduliBudget values bits≤uniformBudget count bits width :=
  (uniform_moduli_budget values bits width bounded).trans
    (uniform_mono values.length bits width count bits width length (Nat.le_refl _) (Nat.le_refl _))

end Cryptopals.CurveAuxiliaryCrtPrice
