import SEAAtkinDegreeCacheDomain
import SEAElkiesFixedGcdWork

set_option autoImplicit false
set_option Elab.async false

/-! Explicit integer/index and early array-comparison prices for the
finite equal-degree scan. Operand bounds come from the original degree
and canonical field cells, including comparisons that reject an order. -/
namespace Cryptopals.SEAAtkinDegreePrices

open SchoofCrtStepWork SchoofSignedProductWork

def natUnit (degree : Nat) : Nat := (2*(degree+2).size+1)^2
def cellUnit (bits : Nat) : Nat := (2*bits+1)^2+4

theorem nat_charge (degree left right : Nat) (hl : left≤degree+2) (hr : right≤degree+2) :
    SchoofSchoolbookWork.charge (left : Int) (right : Int)≤natUnit degree :=
  charge_bound left right (degree+2).size
    (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hl)
    (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hr)

def equalCells : List Int→List Int→Bool
  | [],[] => true
  | [],_::_ => false
  | _::_,[] => false
  | left::ls,right::rs => if left=right then equalCells ls rs else false

def equalityCost : List Int→List Int→Nat
  | [],_ => 1
  | _::_,[] => 1
  | left::ls,right::rs => charge left right+3+(if left=right then equalityCost ls rs else 0)

theorem equal_cells_iff (left right : List Int) : equalCells left right=true ↔ left=right := by
  induction left generalizing right with
  | nil => cases right <;> simp [equalCells]
  | cons value rest ih =>
      cases right with
      | nil => simp [equalCells]
      | cons next later =>
          by_cases same : value=next <;> simp [equalCells,same,ih]

theorem equality_cost (bits : Nat) (left right : List Int)
    (hl : SEASeriesReductionWork.Bounded left bits) (hr : SEASeriesReductionWork.Bounded right bits) :
    equalityCost left right≤(left.length+1)*cellUnit bits := by
  induction left generalizing right with
  | nil => simp [equalityCost,cellUnit]
  | cons value rest ih =>
      cases right with
      | nil =>
          simp only [equalityCost,List.length_cons,Nat.add_mul,Nat.one_mul]
          unfold cellUnit
          omega
      | cons next later =>
          have compared := charge_bound value next bits (hl value List.mem_cons_self) (hr next List.mem_cons_self)
          have future := ih later (fun v h => hl v (List.mem_cons_of_mem value h))
            (fun v h => hr v (List.mem_cons_of_mem next h))
          simp only [Nat.add_mul,Nat.one_mul] at future
          simp only [equalityCost,List.length_cons,Nat.add_mul,Nat.one_mul]
          by_cases same : value=next <;> simp only [same,↓reduceIte] at compared ⊢ <;> unfold cellUnit at * <;> omega

def comparisonCost (left right : List Int) : Nat := charge left.length right.length+equalityCost left right+6
def comparisonBudget (p degree : Nat) : Nat := natUnit degree+(degree+1)*cellUnit p.size+6

theorem comparison_cost (p degree : Nat) (value : List Int) (large : 2≤degree)
    (bounded : Bounded p.size degree value) [Fact (Nat.Prime p)] :
    comparisonCost value SEAAtkinFrobeniusSeedWork.x≤comparisonBudget p degree := by
  have lengthTest : charge value.length (2 : Int)≤natUnit degree :=
    nat_charge degree value.length 2 (by have := bounded.1; omega) (by omega)
  have cells := equality_cost p.size value SEAAtkinFrobeniusSeedWork.x bounded.2
    (SEAAtkinFrobeniusSeedWork.x_bound p degree large).2
  have count := Nat.mul_le_mul_right (cellUnit p.size) (Nat.add_le_add_right bounded.1 1)
  unfold comparisonCost comparisonBudget
  change charge value.length 2+equalityCost value SEAAtkinFrobeniusSeedWork.x+6≤_
  omega

end Cryptopals.SEAAtkinDegreePrices
