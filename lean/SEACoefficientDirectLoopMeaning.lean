import SEACoefficientDirectStructure
import SEACoefficientRowsMeaning
import SEAWeierstrassConvolution59

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! The actual direct seed/prelude and recurrence stream compute the
formal quadratic Weierstrass recurrence. Every dependency lies in the
already computed prefix. No recurrence invariant is an external premise. -/
namespace Cryptopals.SEACoefficientDirectLoopMeaning

open SEACoefficientDirectLoopWork SEACoefficientDirectStructure
open SEAWeierstrassConvolution59

attribute [local irreducible] rows SEACoefficientRowsWork.seed SEACoefficientRowsWork.direct

def Refines (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (last : Nat) (cells : Cells) : Prop :=
  ∀ k, k ≤ last → (cells k : ZMod p)=directCoefficient (a : ZMod p) (b : ZMod p) k

theorem prepare_refines (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (after : Cells) (returned : (prepare csharp p precision a b).value=some after) :
    Refines p a b (min precision 2) after := by
  obtain ⟨before,first,second⟩ := prepare_witness csharp p precision a b after returned
  intro k within
  have low : k ≤ 2 := within.trans (Nat.min_le_right _ _)
  have available : k ≤ precision := within.trans (Nat.min_le_left _ _)
  interval_cases k
  · rw [prepare_zero csharp p precision a b after returned,Int.cast_zero,directCoefficient]
  · obtain ⟨answer,found,stored⟩ := returned_seed_witness csharp p 1 5 a initial before
      (guarded_seed_entered csharp p precision 1 5 a initial before available first)
    have retained := guarded_seed_untouched csharp p precision 2 7 b before after second 1 (by omega)
    rw [retained,stored,Function.update_self,directCoefficient]
    exact SEACoefficientRowsMeaning.seed_formula csharp p 5 a answer found
  · obtain ⟨answer,found,stored⟩ := returned_seed_witness csharp p 2 7 b before after
      (guarded_seed_entered csharp p precision 2 7 b before after available second)
    rw [stored,Function.update_self,directCoefficient]
    exact SEACoefficientRowsMeaning.seed_formula csharp p 7 b answer found

theorem update_refines (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (index : Nat) (before : Cells)
    (valid : Refines p a b (index-1) before) (value : Int)
    (correct : (value : ZMod p)=directCoefficient (a : ZMod p) (b : ZMod p) index) :
    Refines p a b index (Function.update before index value) := by
  intro k within
  by_cases same : k=index
  · subst k; simpa only [Function.update_self] using correct
  · rw [Function.update_of_ne same]
    exact valid k (by omega)

theorem returned_row_coefficient (csharp : Bool) (p index : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (large : 3 ≤ index) (before : Cells) (valid : Refines p a b (index-1) before)
    (answer : SEAHeightProgram.Environment)
    (returned : (SEACoefficientRowsWork.direct csharp p index before).value=some answer) :
    (answer 16 : ZMod p)=directCoefficient (a : ZMod p) (b : ZMod p) index := by
  obtain ⟨n,rfl⟩ : ∃ n, index=n+3 := ⟨index-3,by omega⟩
  rw [SEACoefficientRowsMeaning.direct_source_recurrence csharp p (n+3) before answer returned]
  have sums : (∑ i ∈ Finset.range (n+3-2), (before (i+1) : ZMod p)*(before (n+3-2-i) : ZMod p))=
      ∑ i ∈ Finset.range (n+1), directCoefficient (a : ZMod p) (b : ZMod p) (i+1)*
        directCoefficient (a : ZMod p) (b : ZMod p) (n+1-i) := by
    rw [show n+3-2=n+1 by omega]
    apply Finset.sum_congr rfl
    intro i member
    have bound := Finset.mem_range.mp member
    rw [valid (i+1) (by omega),valid (n+1-i) (by omega)]
  have finite := Fin.sum_univ_eq_sum_range
    (fun i : Nat => directCoefficient (a : ZMod p) (b : ZMod p) (i+1)*
      directCoefficient (a : ZMod p) (b : ZMod p) (n+1-i)) (n+1)
  rw [sums,directCoefficient,finite]
  have denominator : (((n+3 : Nat) : ZMod p)-2)*(2*((n+3 : Nat) : ZMod p)+3)=
      ((n+1 : Nat) : ZMod p)*((2*(n+3)+3 : Nat) : ZMod p) := by
    push_cast
    ring
  rw [denominator]

theorem returned_step_refines (csharp : Bool) (p index : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (large : 3 ≤ index) (before after : Cells) (valid : Refines p a b (index-1) before)
    (returned : (step csharp p index before).value=some after) : Refines p a b index after := by
  obtain ⟨answer,found,rfl⟩ := returned_step_witness csharp p index before after returned
  exact update_refines p a b index before valid (answer 16)
    (returned_row_coefficient csharp p index a b large before valid answer found)

theorem returned_rows_refine (csharp : Bool) (p precision count : Nat) [Fact (Nat.Prime p)]
    (fits : count ≤ precision-2) (a b : Int) (after : Cells)
    (returned : (rows csharp p precision a b count).value=some after) :
    Refines p a b (min precision 2+count) after := by
  induction count generalizing after with
  | zero =>
    rw [rows] at returned
    simpa only [Nat.add_zero] using prepare_refines csharp p precision a b after returned
  | succ count ih =>
    rw [rows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    have previous := ih (by omega) before earlier
    have first : min precision 2=2 := Nat.min_eq_right (by omega)
    have old : Refines p a b (count+3-1) before := by
      simpa only [first,show 2+count=count+3-1 by omega] using previous
    have next := returned_step_refines csharp p (count+3) a b (by omega) before after old later
    simpa only [first,show 2+(count+1)=count+3 by omega] using next

theorem returned_compute_refines (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (after : Cells) (returned : (compute csharp p precision a b).value=some after) : Refines p a b precision after := by
  have body := returned_rows_refine csharp p precision (precision-2) (Nat.le_refl _) a b after returned
  have count : min precision 2+(precision-2)=precision := by omega
  rwa [count] at body

theorem returned_values_field (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (after : Cells) (returned : (compute csharp p precision a b).value=some after) (k : Nat) (within : k ≤ precision) :
    ((values precision after).getD k 0 : ZMod p)=directCoefficient (a : ZMod p) (b : ZMod p) k := by
  rw [values_coefficient precision after k within]
  exact returned_compute_refines csharp p precision a b after returned k within

end Cryptopals.SEACoefficientDirectLoopMeaning
