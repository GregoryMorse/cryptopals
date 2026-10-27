import SEAEtaParameterBounds

set_option autoImplicit false

/-! The finite least-multiplier search, selected integer arithmetic and
complete weight-array construction. Failed guards and the final accepted
test are charged. Native checked expressions have the preceding bounds. -/
namespace Cryptopals.SEAEtaParameterWork

open SEAEtaParameters SEAEtaParameterBounds EuclideanWorkBound

def scan (ell start : Nat) : Nat → Option Nat
  | 0 => none
  | n+1 => if (start*(ell-1))%12=0 then some start else scan ell (start+1) n

theorem scan_exact (ell start fuel : Nat) (positive : 0<start) (before : start≤sourceS ell)
    (enough : sourceS ell<start+fuel) : scan ell start fuel=some (sourceS ell) := by
  induction fuel generalizing start with
  | zero => omega
  | succ n ih =>
      by_cases last : start=sourceS ell
      · simp only [scan,last,source_s_divisible,ite_true]
      · have rejected := earlier_rejected ell start positive (by omega)
        rw [scan,ite_eq_right rejected]
        exact ih (start+1) (by omega) (by omega) (by omega)

theorem finite_search (ell : Nat) : scan ell 1 12=some (sourceS ell) :=
  scan_exact ell 1 12 (by decide) (source_s_positive ell) (by have := source_s_le_twelve ell; omega)

def cap (ell verification : Nat) : Nat :=
  12*(ell+1)+expanded ell verification+verification+precision ell verification+13
def bits (ell verification : Nat) : Nat := (cap ell verification).size
def unit (ell verification : Nat) : Nat := (2*bits ell verification+1)^2

theorem price (ell verification left right : Nat) (hl : left≤cap ell verification) (hr : right≤cap ell verification) :
    divisionCharge left right≤unit ell verification := by
  have upper : cap ell verification<2^(cap ell verification).size := Nat.size_le.mp (le_refl _)
  exact division_charge_bound left right (bits ell verification) (hl.trans_lt upper) (hr.trans_lt upper)

def guardCost (ell candidate : Nat) : Nat :=
  divisionCharge ell 1+divisionCharge candidate (ell-1)+
    divisionCharge (candidate*(ell-1)) 12+divisionCharge ((candidate*(ell-1))%12) 0+4

def searchWork (csharp : Bool) (ell : Nat) : Nat :=
  6+∑ k∈Finset.range (sourceS ell),
    (guardCost ell (k+1)+if csharp then
      (if k+1<sourceS ell then divisionCharge (k+1) 1+2 else 0) else 4)

def searchBudget (ell verification : Nat) : Nat := 6+12*(5*unit ell verification+8)

theorem guard_cost (ell verification candidate : Nat) (reached : candidate≤12) :
    guardCost ell candidate≤4*unit ell verification+4 := by
  have product := Nat.mul_le_mul reached (Nat.sub_le ell 1)
  have rem := Nat.mod_lt (candidate*(ell-1)) (by decide : 0<12)
  have a := price ell verification ell 1 (by unfold cap; omega) (by unfold cap; omega)
  have b := price ell verification candidate (ell-1) (by unfold cap; omega) (by unfold cap; omega)
  have c := price ell verification (candidate*(ell-1)) 12 (by unfold cap; omega) (by unfold cap; omega)
  have d := price ell verification ((candidate*(ell-1))%12) 0 (by unfold cap; omega) (by unfold cap; omega)
  unfold guardCost
  omega

theorem search_cost (csharp : Bool) (ell verification : Nat) : searchWork csharp ell≤searchBudget ell verification := by
  have count := source_s_le_twelve ell
  have summed := Finset.sum_le_sum (f := fun k : Nat =>
    guardCost ell (k+1)+if csharp then (if k+1<sourceS ell then divisionCharge (k+1) 1+2 else 0) else 4)
    (g := fun _ => 5*unit ell verification+8) (s := Finset.range (sourceS ell)) (by
      intro k member
      have inside := Finset.mem_range.mp member
      have paid := guard_cost ell verification (k+1) (by omega)
      have advance := price ell verification (k+1) 1 (by unfold cap; omega) (by unfold cap; omega)
      cases csharp <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;>
        (try split) <;> omega)
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul,Nat.cast_id] at summed
  have bound := Nat.mul_le_mul_right (5*unit ell verification+8) count
  unfold searchWork searchBudget
  omega

def selectedPairs (ell verification : Nat) : List (Nat×Nat) :=
  [(ell,1),(sourceS ell,ell-1),(sourceS ell*(ell-1),12),
    (sourceV ell,2),(sourceV ell+2,verification),(ell,precision ell verification)]
def selectedWork (ell verification : Nat) : Nat :=
  ((selectedPairs ell verification).map (fun pair => divisionCharge pair.1 pair.2)).sum+7

theorem selected_operands (ell verification : Nat) (positive : 0<ell) :
    ∀ pair∈selectedPairs ell verification,pair.1≤cap ell verification ∧ pair.2≤cap ell verification := by
  have s := source_s_le_twelve ell
  have v := v_lt ell positive
  have raw := Nat.mul_le_mul s (Nat.sub_le ell 1)
  have retained := precision_covers ell verification
  have predecessor := Nat.sub_le ell 1
  intro pair member
  simp only [selectedPairs,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl|rfl|rfl|rfl|rfl <;> dsimp only <;> unfold cap <;> constructor <;> omega

theorem selected_cost (ell verification : Nat) (positive : 0<ell) :
    selectedWork ell verification≤6*unit ell verification+7 := by
  have operands := selected_operands ell verification positive
  have summed := List.sum_le_sum (l := selectedPairs ell verification)
    (f := fun pair => divisionCharge pair.1 pair.2) (g := fun _ => unit ell verification)
    (fun pair member => price ell verification pair.1 pair.2 (operands pair member).1 (operands pair member).2)
  simp only [selectedPairs,List.map_cons,List.map_nil,List.sum_cons,List.sum_nil] at summed
  simp only [selectedWork,selectedPairs,List.map_cons,List.map_nil,List.sum_cons,List.sum_nil]
  omega

def weightCell (ell stage : Nat) : Nat :=
  divisionCharge stage (sourceV ell)+divisionCharge (stage*sourceV ell) ell+
    divisionCharge stage 1+divisionCharge stage (ell+2)+stage.size+6
def weightsWork (ell : Nat) : Nat := ell+7+(∑ i∈Finset.range (ell+2),weightCell ell i)+divisionCharge (ell+2) (ell+2)+1
def weightsBudget (ell verification : Nat) : Nat := ell+7+(ell+2)*(4*unit ell verification+bits ell verification+6)+unit ell verification+1

theorem weight_cell_cost (ell verification stage : Nat) (positive : 0<ell) (reached : stage≤ell+1) :
    weightCell ell stage≤4*unit ell verification+bits ell verification+6 := by
  have v := v_lt ell positive
  have product := stage_product_inside ell verification stage positive reached
  have a := price ell verification stage (sourceV ell) (by unfold cap; omega) (by unfold cap; omega)
  have b := price ell verification (stage*sourceV ell) ell (by unfold cap; omega) (by unfold cap; omega)
  have c := price ell verification stage 1 (by unfold cap; omega) (by unfold cap; omega)
  have d := price ell verification stage (ell+2) (by unfold cap; omega) (by unfold cap; omega)
  have index : stage.size≤bits ell verification := Nat.size_le_size (by unfold cap; omega)
  unfold weightCell
  omega

theorem weights_cost (ell verification : Nat) (positive : 0<ell) : weightsWork ell≤weightsBudget ell verification := by
  have summed := Finset.sum_le_sum (fun i (member : i∈Finset.range (ell+2)) =>
    weight_cell_cost ell verification i positive (by have := Finset.mem_range.mp member; omega))
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul,Nat.cast_id] at summed
  have final := price ell verification (ell+2) (ell+2) (by unfold cap; omega) (by unfold cap; omega)
  unfold weightsWork weightsBudget
  omega

def weights (ell : Nat) : List Nat := List.ofFn (fun i : Fin (ell+2) => weight ell i)

theorem weights_length (ell : Nat) : (weights ell).length=ell+2 := List.length_ofFn

theorem weights_coefficient (ell stage : Nat) (inside : stage<ell+2) : (weights ell).getD stage 0=weight ell stage := by
  rw [List.getD_eq_getElem _ _ (by rw [weights_length]; exact inside)]
  exact List.getElem_ofFn _

theorem every_weight_inside (ell verification : Nat) (positive : 0<ell) :
    ∀ value∈weights ell,value<precision ell verification := by
  intro value member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  exact weight_inside ell verification i positive (by have := i.isLt; omega)

end Cryptopals.SEAEtaParameterWork
