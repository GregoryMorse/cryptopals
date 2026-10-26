import SchoofWeightedMemoBounds
import SchoofDivisionIndexWork
import SchoofDivisionOddWork
import SchoofDivisionFreeWork
import SchoofDivisionEvenFinishWork

set_option autoImplicit false

/-! Discharge the weighted evaluator's local-work premise from the proved
division-polynomial mathematics. All child widths follow from the actual
selected indices; no per-cache operand certificate is supplied. -/
namespace Cryptopals.SchoofDivisionMemoAssemblyWork

open SchoofTorsionRing SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofRecurrenceSchedule

def width (limit : Nat) : Nat := (max limit 4)^2+1

noncomputable def tagged (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b half : Int) (n : Nat) (values : List SchoofDivisionMemo.Value) : Nat :=
  SchoofDivisionIndexWork.cost .tagged n+
    (if n ≤ 4 then SchoofDivisionBaseWork.cost csharp false p a b n else
      if n%2=1 then
        match values with
        | [upper,middle,lower,high] => SchoofDivisionOddWork.cost csharp p [b,a,0,1] upper middle lower high
        | _ => 2
      else
        match values with
        | [upper,left,_,lower,right,_,middle] =>
            SchoofDivisionEvenFinishWork.fullCost csharp p a b half middle upper left lower right
        | _ => 2)+2

def taggedBudget (height bits limit : Nat) : Nat :=
  SchoofDivisionIndexWork.budget bits+
    max (SchoofDivisionBaseWork.budget height)
      (max (SchoofDivisionOddWork.budget height (width limit))
        (SchoofDivisionEvenFinishWork.fullBudget height (width limit)))+2

theorem tagged_local_bound (csharp : Bool) (p height bits limit : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (limitBits : limit.size ≤ bits)
    (a b half : Int) (ha : Cell p a) (hb : Cell p b) (hh : Cell p half)
    (halfLaw : (2:ZMod p)*(half:ZMod p)=1) (n : Nat) (selected : n ≤ limit) :
    tagged csharp p a b half n
      ((SchoofRecurrenceSchedule.children .tagged n).map
        (SchoofDivisionMemo.spec p a b half halfLaw)) ≤ taggedBudget height bits limit := by
  have positive : 0 < p := (Fact.out : Nat.Prime p).pos
  have aBits := Nat.size_le.mpr ((cell_nat_abs p a ha).trans within)
  have bBits := Nat.size_le.mpr ((cell_nat_abs p b hb).trans within)
  have control := SchoofDivisionIndexWork.cost_bound .tagged n bits ((Nat.size_le_size selected).trans limitBits)
  have hf := SchoofDivisionEvenFinishWork.literal_cubic_bounded p height within a b ha hb
  have child : ∀ index ∈ SchoofRecurrenceSchedule.children .tagged n,
      SchoofDivisionTaggedWork.BoundedValue height (width limit)
        (SchoofDivisionMemo.spec p a b half halfLaw index) := by
    intro index member
    have smaller := child_descends .tagged n index member
    exact SchoofDivisionMemoBounds.tagged_selected_index_bound p height large within
      a b half halfLaw (max limit 4) index (by omega)
  by_cases small : n ≤ 4
  · simp only [tagged,ite_eq_left small,taggedBudget]
    have base := SchoofDivisionBaseWork.cost_bound csharp false p height large within a b aBits bBits n
    exact Nat.add_le_add_right
      (Nat.add_le_add control (base.trans (Nat.le_max_left _ _))) 2
  · by_cases odd : n%2=1
    · have upper := child (n/2+2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have middle := child (n/2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have lower := child (n/2-1) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have high := child (n/2+1) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have block :=  SchoofDivisionOddWork.cost_bound csharp p height (width limit) positive within
        [b,a,0,1] _ _ _ _ hf upper middle lower high
      have chosen := (Nat.le_max_left
        (SchoofDivisionOddWork.budget height (width limit))
        (SchoofDivisionEvenFinishWork.fullBudget height (width limit))).trans
        (Nat.le_max_right (SchoofDivisionBaseWork.budget height) _)
      simpa only [tagged,taggedBudget,SchoofRecurrenceSchedule.children,ite_eq_right small,ite_eq_left odd,
        List.map_cons,List.map_nil] using Nat.add_le_add_right (Nat.add_le_add control (block.trans chosen)) 2
    · have upper := child (n/2+2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have middle := child (n/2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have left := child (n/2-1) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have lower := child (n/2-2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have right := child (n/2+1) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have block :=  SchoofDivisionEvenFinishWork.full_cost_bound csharp p height (width limit) large within
        a b half ha hb hh _ _ _ _ _ middle upper left lower right
      have chosen := (Nat.le_max_right
        (SchoofDivisionOddWork.budget height (width limit))
        (SchoofDivisionEvenFinishWork.fullBudget height (width limit))).trans
        (Nat.le_max_right (SchoofDivisionBaseWork.budget height) _)
      simpa only [tagged,taggedBudget,SchoofRecurrenceSchedule.children,ite_eq_right small,ite_eq_right odd,
        List.map_cons,List.map_nil] using Nat.add_le_add_right (Nat.add_le_add control (block.trans chosen)) 2

def free (csharp : Bool) (p : Nat) (a b : Int) (factor : List Int)
    (n : Nat) (values : List (List Int)) : Nat :=
  SchoofDivisionIndexWork.cost .divisionFree n+
    (if n ≤ 4 then SchoofDivisionBaseWork.cost csharp true p a b n else
      if n%2=1 then
        match values with
        | [upper,middle,lower,high] => SchoofDivisionFreeWork.oddCost csharp p factor (n/2) upper middle lower high
        | _ => 2
      else
        match values with
        | [left,_,upper,lower,right,_,middle] =>
            SchoofDivisionFreeWork.evenCost csharp p middle upper left lower right
        | _ => 2)+2

def freeBudget (height bits limit : Nat) : Nat :=
  SchoofDivisionIndexWork.budget bits+
    max (SchoofDivisionBaseWork.budget height)
      (max (SchoofDivisionFreeWork.oddBudget height (width limit))
        (SchoofDivisionFreeWork.evenBudget height (width limit)))+2

theorem free_local_bound (csharp : Bool) (p height bits limit : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (limitBits : limit.size ≤ bits)
    (a b : Int) (ha : Cell p a) (hb : Cell p b) (factor : List Int)
    (factorBound : Bounded height 7 factor) (n : Nat) (selected : n ≤ limit) :
    free csharp p a b factor n
      ((SchoofRecurrenceSchedule.children .divisionFree n).map (SchoofDivisionFreeMemo.spec p a b)) ≤
        freeBudget height bits limit := by
  have positive : 0 < p := (Fact.out : Nat.Prime p).pos
  have aBits := Nat.size_le.mpr ((cell_nat_abs p a ha).trans within)
  have bBits := Nat.size_le.mpr ((cell_nat_abs p b hb).trans within)
  have control := SchoofDivisionIndexWork.cost_bound .divisionFree n bits ((Nat.size_le_size selected).trans limitBits)
  have child : ∀ index ∈ SchoofRecurrenceSchedule.children .divisionFree n,
      Bounded height (width limit) (SchoofDivisionFreeMemo.spec p a b index) := by
    intro index member
    have smaller := child_descends .divisionFree n index member
    exact SchoofDivisionMemoBounds.free_selected_index_bound p height large within
      a b (max limit 4) index (by omega)
  by_cases small : n ≤ 4
  · simp only [free,ite_eq_left small,freeBudget]
    have base := SchoofDivisionBaseWork.cost_bound csharp true p height large within a b aBits bBits n
    exact Nat.add_le_add_right
      (Nat.add_le_add control (base.trans (Nat.le_max_left _ _))) 2
  · by_cases odd : n%2=1
    · have upper := child (n/2+2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have middle := child (n/2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have lower := child (n/2-1) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have high := child (n/2+1) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have block :=  SchoofDivisionFreeWork.odd_cost_bound csharp p height (width limit) positive within
        factor (n/2) _ _ _ _ factorBound upper middle lower high
      have chosen := (Nat.le_max_left
        (SchoofDivisionFreeWork.oddBudget height (width limit))
        (SchoofDivisionFreeWork.evenBudget height (width limit))).trans
        (Nat.le_max_right (SchoofDivisionBaseWork.budget height) _)
      simpa only [free,freeBudget,SchoofRecurrenceSchedule.children,ite_eq_right small,ite_eq_left odd,
        List.map_cons,List.map_nil] using Nat.add_le_add_right (Nat.add_le_add control (block.trans chosen)) 2
    · have upper := child (n/2+2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have middle := child (n/2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have left := child (n/2-1) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have lower := child (n/2-2) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have right := child (n/2+1) (by simp [SchoofRecurrenceSchedule.children,small,odd])
      have block :=  SchoofDivisionFreeWork.even_cost_bound csharp p height (width limit) positive within
        _ _ _ _ _ middle upper left lower right
      have chosen := (Nat.le_max_right
        (SchoofDivisionFreeWork.oddBudget height (width limit))
        (SchoofDivisionFreeWork.evenBudget height (width limit))).trans
        (Nat.le_max_right (SchoofDivisionBaseWork.budget height) _)
      simpa only [free,freeBudget,SchoofRecurrenceSchedule.children,ite_eq_right small,ite_eq_right odd,
        List.map_cons,List.map_nil] using Nat.add_le_add_right (Nat.add_le_add control (block.trans chosen)) 2

end Cryptopals.SchoofDivisionMemoAssemblyWork
