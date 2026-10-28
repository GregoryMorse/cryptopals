import SEAEtaExtractionPrefix

set_option autoImplicit false

/-! Full inner-degree extraction arithmetic, including the saved pivot,
every raw multiplication/subtraction, normalization, index/control fees
and the final failed loop test.  Heights depend on the incoming residual
and original basis, never on an already-computed output bound. -/
namespace Cryptopals.SEAEtaExtractionWork

open SEASeriesReductionWork SEAEtaExtractionPrefix SchoofCrtStepWork

def width (residualBits basisBits : Nat) : Nat := residualBits+basisBits+1

def controls (precision shift k : Nat) : Nat :=
  2*charge k shift+charge k 1+charge k (precision-shift : Nat)+
    charge precision shift+8

def finalControls (precision shift : Nat) : Nat :=
  charge precision shift+charge (precision-shift : Nat) (precision-shift : Nat)+1

def cellCost (context : Context) (residual basis : Nat→Int) (precision shift k : Nat) : Nat :=
  charge (residual shift) (basis k)+charge (residual (shift+k)) (residual shift*basis k)+
    cost context (raw residual basis shift (shift+k))+
    (residual shift).natAbs.size+(basis k).natAbs.size+(residual (shift+k)).natAbs.size+
    controls precision shift k+9

def arithmeticBudget (context : Context) (residualBits basisBits : Nat) : Nat :=
  2*(2*width residualBits basisBits+1)^2+
    SEASeriesReductionWork.budget context (width residualBits basisBits)+
    3*width residualBits basisBits+9

structure Report where
  residual : Nat→Int
  work : Nat
  updates : Nat

def compute (context : Context) (residual basis : Nat→Int) (precision shift : Nat) : Report :=
  ⟨state context residual basis shift (precision-shift),
    (∑ k∈Finset.range (precision-shift),cellCost context residual basis precision shift k)+
      finalControls precision shift,
    precision-shift⟩

def budget (context : Context) (precision shift residualBits basisBits : Nat) : Nat :=
  (precision-shift)*arithmeticBudget context residualBits basisBits+
    (∑ k∈Finset.range (precision-shift),controls precision shift k)+
    finalControls precision shift

theorem cell_cost (context : Context) (residual basis : Nat→Int)
    (precision shift k residualBits basisBits : Nat)
    (pivot : (residual shift).natAbs.size ≤ residualBits)
    (cell : (residual (shift+k)).natAbs.size ≤ residualBits)
    (entry : (basis k).natAbs.size ≤ basisBits) :
    cellCost context residual basis precision shift k ≤
      arithmeticBudget context residualBits basisBits+controls precision shift k := by
  have index : shift+k-shift=k := by omega
  have product := product_bits residual basis shift (shift+k) residualBits basisBits pivot (by simpa only [index] using entry)
  have bounded := raw_bits residual basis shift (shift+k) residualBits basisBits pivot cell (by simpa only [index] using entry)
  have a : (residual shift).natAbs.size ≤ width residualBits basisBits := by unfold width; omega
  have b : (basis k).natAbs.size ≤ width residualBits basisBits := by unfold width; omega
  have c : (residual (shift+k)).natAbs.size ≤ width residualBits basisBits := by unfold width; omega
  have d : (residual shift*basis k).natAbs.size ≤ width residualBits basisBits := by
    simp only [index] at product
    unfold width
    omega
  have multiply := charge_bound _ _ _ a b
  have subtract := charge_bound _ _ _ c d
  have reduced := SEASeriesReductionWork.complete_cost context _ _ bounded
  dsimp only [cellCost,arithmeticBudget,width] at *
  omega

theorem complete_cost (context : Context) (residual basis : Nat→Int)
    (precision shift residualBits basisBits : Nat) (inside : shift<precision)
    (hr : ∀ n<precision,(residual n).natAbs.size ≤ residualBits)
    (hb : ∀ n<precision-shift,(basis n).natAbs.size ≤ basisBits) :
    (compute context residual basis precision shift).work ≤ budget context precision shift residualBits basisBits := by
  have summed := Finset.sum_le_sum (s := Finset.range (precision-shift)) (fun k member =>
    cell_cost context residual basis precision shift k residualBits basisBits (hr shift inside)
      (hr (shift+k) (by have := Finset.mem_range.mp member; omega))
      (hb k (Finset.mem_range.mp member)))
  simp only [Finset.sum_add_distrib,Finset.sum_const,Finset.card_range,nsmul_eq_mul,Nat.cast_id] at summed
  dsimp only [compute,budget]
  omega

theorem exact_updates (context : Context) (residual basis : Nat→Int) (precision shift : Nat) :
    (compute context residual basis precision shift).updates=precision-shift := rfl

theorem source_step (context : Context) (residual basis : Nat→Int) (shift completed : Nat) :
    state context residual basis shift (completed+1)=
      Function.update (state context residual basis shift completed) (shift+completed)
        (normalize context (state context residual basis shift completed (shift+completed)-
          residual shift*basis completed)) := SEAEtaExtractionPrefix.source_step context residual basis shift completed

theorem integer_output_bounds (context : Context) (residual basis : Nat→Int)
    (precision shift residualBits basisBits : Nat) (inside : shift<precision) (mode : context.modulus=none)
    (hr : ∀ n<precision,(residual n).natAbs.size ≤ residualBits)
    (hb : ∀ n<precision-shift,(basis n).natAbs.size ≤ basisBits) :
    ∀ n<precision,((compute context residual basis precision shift).residual n).natAbs.size ≤ width residualBits basisBits := by
  intro n hn
  by_cases before : n<shift
  · change (state context residual basis shift (precision-shift) n).natAbs.size ≤ _
    rw [earlier_unchanged context residual basis shift (precision-shift) n before]
    have := hr n hn
    unfold width
    omega
  · exact integer_prefix_bits context residual basis shift (precision-shift) n residualBits basisBits mode
      (hr shift inside) (hr n hn) (hb (n-shift) (by omega))

theorem saved_pivot_clears (context : Context) (residual basis : Nat→Int) (precision shift : Nat)
    (inside : shift<precision) (head : basis 0=1) :
    (compute context residual basis precision shift).residual shift=0 :=
  SEAEtaExtractionPrefix.saved_pivot_clears context residual basis shift (precision-shift) (by omega) head

theorem earlier_cells_unchanged (context : Context) (residual basis : Nat→Int) (precision shift n : Nat)
    (before : n<shift) : (compute context residual basis precision shift).residual n=residual n :=
  earlier_unchanged context residual basis shift (precision-shift) n before

end Cryptopals.SEAEtaExtractionWork
