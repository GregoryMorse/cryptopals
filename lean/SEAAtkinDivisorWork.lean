import SEAAtkinDivisorCounts
import SEAAtkinDivisorBounds

set_option autoImplicit false
set_option Elab.async false

/-! Complete all-outcome work of the actual shrinking loop. The original
input derives every height, square-root candidate bound, global division
bound and output-copy bound; no factorization is supplied to pricing. -/
namespace Cryptopals.SEAAtkinDivisorWork

open SEAAtkinDivisorPrices SEAAtkinDivisorPrograms SEAAtkinDivisorBounds

theorem loop_cost (csharp : Bool) (original value divisor : Nat) (lower : 2≤divisor)
    (valueBound : value≤original) (divisorBound : divisor≤original+2) :
    (loop csharp value divisor lower).work≤
      ((loop csharp value divisor lower).rounds+1)*outerUnit (height original)+
        (loop csharp value divisor lower).divisions*stripUnit (height original) := by
  have hv := residual_bits original value valueBound
  have hd := offset_bits original divisor divisorBound
  have guard := guard_cost csharp value divisor (height original) hv hd
  rw [loop]
  split
  · rename_i active
    have domain := running_domain csharp value divisor lower active
    have nextBound := next_divisor csharp original value divisor lower active valueBound
    have increment := increment_cost divisor (height original) (height_positive original) hd
      (offset_bits original (divisor+1) nextBound)
    have tested := check_cost value divisor (height original) hv hd
    split
    · rename_i divisible
      let stripped := SEAAtkinDivisorStrip.compute divisor value lower domain.1
      let later := loop csharp stripped.residue (divisor+1) (by omega)
      have drop : stripped.residue≤value := (SEAAtkinDivisorStrip.basic divisor value lower domain.1).1
      have inner : stripped.work≤(stripped.divisions+1)*stripUnit (height original) :=
        SEAAtkinDivisorStrip.complete_cost divisor value (height original) lower domain.1 hd hv
      have future : later.work≤(later.rounds+1)*outerUnit (height original)+later.divisions*stripUnit (height original) :=
        loop_cost csharp original stripped.residue (divisor+1) (by omega) (drop.trans valueBound) nextBound
      have appended := append_cost divisor (height original) hd
      have localBound : guardCost csharp value divisor+checkCost value divisor+appendCost divisor+
          incrementCost divisor+stripUnit (height original)+6≤outerUnit (height original) := by
        unfold outerUnit
        omega
      change guardCost csharp value divisor+checkCost value divisor+appendCost divisor+stripped.work+
        incrementCost divisor+later.work+6≤(later.rounds+1+1)*outerUnit (height original)+
          (stripped.divisions+later.divisions)*stripUnit (height original)
      simp only [Nat.add_mul,Nat.one_mul] at inner future ⊢
      omega
    · let later := loop csharp value (divisor+1) (by omega)
      have future : later.work≤(later.rounds+1)*outerUnit (height original)+later.divisions*stripUnit (height original) :=
        loop_cost csharp original value (divisor+1) (by omega) valueBound nextBound
      have localBound : guardCost csharp value divisor+checkCost value divisor+incrementCost divisor+4≤outerUnit (height original) := by
        unfold outerUnit
        omega
      change guardCost csharp value divisor+checkCost value divisor+incrementCost divisor+later.work+4≤
        (later.rounds+1+1)*outerUnit (height original)+later.divisions*stripUnit (height original)
      simp only [Nat.add_mul,Nat.one_mul] at future ⊢
      omega
  · have finish := finish_cost value (height original) (height_positive original) hv
    dsimp only
    simp only [Nat.zero_add,Nat.one_mul,Nat.zero_mul,Nat.add_zero]
    unfold outerUnit
    omega
termination_by value+2-divisor
decreasing_by
  all_goals have active : running csharp value divisor := by assumption
  · exact step_decrease csharp value divisor _ lower active
      (SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1).1
  · exact step_decrease csharp value divisor value lower active (Nat.le_refl _)

theorem copy_cost (values : List Nat) (bits : Nat) (bounded : ∀ value∈values,value.size≤bits) :
    copyCost values≤values.length*(unit bits+2)+3 := by
  induction values with
  | nil => simp [copyCost]
  | cons value rest ih =>
      have head := charge_bound value 0 bits (bounded value List.mem_cons_self) (by simp)
      have tail := ih (fun cell member => bounded cell (List.mem_cons_of_mem value member))
      simp only [copyCost,List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul] at tail ⊢
      omega

theorem output_copy_cost (csharp : Bool) (value : Nat) :
    copyCost (compute csharp value).factors≤(value.size-1)*(unit value.size+2)+3 := by
  have copied := copy_cost (compute csharp value).factors value.size
    (fun cell member => SEAAtkinDivisorCounts.factor_bits csharp value cell member)
  have length := Nat.mul_le_mul_right (unit value.size+2) (SEAAtkinDivisorCounts.output_bound csharp value)
  omega

def budget (value : Nat) : Nat :=
  (Nat.sqrt value+1)*outerUnit (height value)+(value.size-1)*stripUnit (height value)+
    (value.size-1)*(unit value.size+2)+3+charge 2 0+8

theorem complete_cost (csharp : Bool) (value : Nat) : (compute csharp value).work≤budget value := by
  let before := loop csharp value 2 (Nat.le_refl _)
  have body : before.work≤(before.rounds+1)*outerUnit (height value)+before.divisions*stripUnit (height value) :=
    loop_cost csharp value value 2 (Nat.le_refl _) (Nat.le_refl _) (by omega)
  have rounds : before.rounds≤Nat.sqrt value-1 := SEAAtkinDivisorCounts.rounds_bound csharp value
  have divisions : before.divisions≤value.size-1 := SEAAtkinDivisorCounts.division_bound csharp value
  have copied : copyCost before.factors≤(value.size-1)*(unit value.size+2)+3 := output_copy_cost csharp value
  have outer := Nat.mul_le_mul_right (outerUnit (height value)) (by omega : before.rounds+1≤Nat.sqrt value+1)
  have inner := Nat.mul_le_mul_right (stripUnit (height value)) divisions
  change before.work+copyCost before.factors+charge 2 0+8≤_
  unfold budget
  omega

theorem potential_cost (csharp : Bool) (value : Nat) :
    (compute csharp value).work≤((compute csharp value).rounds+1)*outerUnit (height value)+
      (compute csharp value).divisions*stripUnit (height value)+
      (value.size-1)*(unit value.size+2)+3+charge 2 0+8 := by
  have body := loop_cost csharp value value 2 (Nat.le_refl _) (Nat.le_refl _) (by omega)
  have copied := output_copy_cost csharp value
  change (loop csharp value 2 (Nat.le_refl _)).work+copyCost (compute csharp value).factors+charge 2 0+8≤
    ((loop csharp value 2 (Nat.le_refl _)).rounds+1)*outerUnit (height value)+
      (loop csharp value 2 (Nat.le_refl _)).divisions*stripUnit (height value)+
      (value.size-1)*(unit value.size+2)+3+charge 2 0+8
  omega

end Cryptopals.SEAAtkinDivisorWork
