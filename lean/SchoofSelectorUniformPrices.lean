import SchoofOddSelectorDomain

set_option autoImplicit false
set_option Elab.async false

/-! Public original-input prices for the actual odd selector. Reached
modulus/cursor/counter sizes come from generated envelopes; no observed
state size or free search callback is a price parameter. -/
namespace Cryptopals.SchoofSelectorUniformPrices

open EuclideanWorkBound SchoofOddSelectorProgram SchoofOddSelectorDomain

def modulusCap (target cutoff : Nat) : Nat := 1+2*target*cutoff
def auxiliaryPrice (csharp : Bool) (field cutoff : Nat) : Nat := SchoofNextAuxiliaryWork.budget csharp field (cutoff : Int)
def checkedPrice (target cutoff capacity : Nat) : Nat := testCost (modulusCap target cutoff) target+counterCost capacity capacity
def stepPrice (csharp : Bool) (field target cutoff capacity : Nat) : Nat :=
  checkedPrice target cutoff capacity+auxiliaryPrice csharp field cutoff+
    appendCost capacity+productCost (modulusCap target cutoff) cutoff+incrementCost capacity+8
def terminalPrice (target cutoff capacity : Nat) : Nat := checkedPrice target cutoff capacity+copyCost capacity+2

theorem fee_mono (left right leftCap rightCap : Nat) (hl : left ≤ leftCap) (hr : right ≤ rightCap) :
    divisionCharge left right ≤ divisionCharge leftCap rightCap := by
  have leftBits := Nat.size_le_size hl
  have rightBits := Nat.size_le_size hr
  unfold divisionCharge
  gcongr

theorem auxiliary_budget_mono (csharp : Bool) (field before after : Nat) (within : before ≤ after) :
    SchoofNextAuxiliaryWork.budget csharp field (before : Int) ≤
      SchoofNextAuxiliaryWork.budget csharp field (after : Int) := by
  have first := SchoofNextPrimeWork.budget_mono csharp before after within
  have second := SchoofNextPrimeWork.budget_mono csharp (2*before) (2*after) (by omega)
  have bits := Nat.size_le_size (show 2*before ≤ 2*after by omega)
  have compared : SchoofNextAuxiliaryWork.comparisonBudget field before ≤ SchoofNextAuxiliaryWork.comparisonBudget field after := by
    unfold SchoofNextAuxiliaryWork.comparisonBudget
    gcongr
  dsimp only [SchoofNextAuxiliaryWork.budget, Int.toNat_natCast]
  omega

theorem auxiliary_call (csharp : Bool) (field cutoff previous : Nat) (within : previous ≤ cutoff) :
    (SchoofNextAuxiliaryProgram.compute csharp field (previous : Int)).work ≤ auxiliaryPrice csharp field cutoff :=
  (SchoofNextAuxiliaryWork.complete_cost csharp field previous).trans (auxiliary_budget_mono csharp field previous cutoff within)

theorem checked_cost (field target cutoff previous modulus capacity count : Nat)
    (domain : Domain field target cutoff previous modulus) (within : count ≤ capacity) :
    testCost modulus target+counterCost count capacity ≤ checkedPrice target cutoff capacity := by
  have modulusBound := domain.modulusBound
  have tested := fee_mono modulus (2*target) (modulusCap target cutoff) (2*target) modulusBound (Nat.le_refl _)
  have counter := fee_mono count capacity capacity capacity within (Nat.le_refl _)
  unfold checkedPrice testCost counterCost
  omega

theorem append_cost (count capacity : Nat) (within : count ≤ capacity) : appendCost count ≤ appendCost capacity := by
  unfold appendCost
  omega

theorem increment_cost (count capacity : Nat) (within : count ≤ capacity) : incrementCost count ≤ incrementCost capacity := by
  have fee := fee_mono count 1 capacity 1 within (Nat.le_refl _)
  unfold incrementCost
  omega

theorem product_cost (field target cutoff previous modulus prime : Nat)
    (domain : Domain field target cutoff previous modulus) (within : prime ≤ cutoff) :
    productCost modulus prime ≤ productCost (modulusCap target cutoff) cutoff := by
  have fee := fee_mono modulus prime (modulusCap target cutoff) cutoff domain.modulusBound within
  unfold productCost
  omega

theorem terminal_cost (field target cutoff previous modulus capacity count : Nat)
    (domain : Domain field target cutoff previous modulus) (within : count ≤ capacity) :
    testCost modulus target+counterCost count capacity+copyCost count+2 ≤ terminalPrice target cutoff capacity := by
  have checked := checked_cost field target cutoff previous modulus capacity count domain within
  unfold terminalPrice copyCost
  omega

theorem step_cost (csharp : Bool) (field target cutoff previous modulus capacity count prime : Nat)
    (domain : Domain field target cutoff previous modulus) (within : count ≤ capacity) (primeBound : prime ≤ cutoff) :
    testCost modulus target+counterCost count capacity+
      (SchoofNextAuxiliaryProgram.compute csharp field (previous : Int)).work+
      appendCost count+productCost modulus prime+incrementCost count+8 ≤ stepPrice csharp field target cutoff capacity := by
  have checked := checked_cost field target cutoff previous modulus capacity count domain within
  have searched := auxiliary_call csharp field cutoff previous domain.within
  have copied := append_cost count capacity within
  have multiplied := product_cost field target cutoff previous modulus prime domain primeBound
  have counted := increment_cost count capacity within
  unfold stepPrice
  omega

end Cryptopals.SchoofSelectorUniformPrices
