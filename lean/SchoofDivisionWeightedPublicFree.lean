import SchoofDivisionWeightedPublicTagged

set_option autoImplicit false

/-! Full public division-free entries. Eager factor/seeds and the final
normalization are included. C# uses stored normalized constructor fields;
Python's raw input reductions are inside the public guard. -/
namespace Cryptopals.SchoofDivisionWeightedPublicFree

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning
open SchoofDivisionWeightedPublicTagged (withCost with_cost_total inputBudget)

noncomputable def pythonAccepted (p : Nat) (a b : Int) (n : Nat) :
    SchoofWeightedMemo.Report (List Int) (List Int) :=
  withCost (SchoofDivisionWeightedEntryCore.free false p (a%(p:Int)) (b%(p:Int)) n)
    (SchoofDivisionEvenFinishWork.inputCost p a b)

def pythonAcceptedBudget (height inputHeight n : Nat) : Nat :=
  SchoofDivisionWeightedEntryCore.freeBudget false height n+inputBudget height inputHeight

theorem python_accepted_bound (p height inputHeight : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (within : p < 2^height) (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight)
    (n : Nat) :
    (pythonAccepted p a b n).result=some (SchoofDivisionFreeMemo.spec p (a%(p:Int)) (b%(p:Int)) n) ∧
    SchoofMemoCacheQuery.Invariant (SchoofDivisionFreeMemo.spec p (a%(p:Int)) (b%(p:Int)))
      (SchoofDivisionWeightedMemo.keyBits n) (pythonAccepted p a b n).cache ∧
    SchoofWeightedMemoBounds.total (pythonAccepted p a b n) ≤ pythonAcceptedBudget height inputHeight n := by
  have cells := SchoofDivisionEvenFinishWork.input_cells p (Fact.out : Nat.Prime p).pos a b
  have core := SchoofDivisionWeightedEntryCore.free_bound false p height large within _ _ cells.1 cells.2 n
  have input := SchoofDivisionEvenFinishWork.input_cost_bound p inputHeight height within a b ha hb
  refine ⟨core.1,core.2.1,?_⟩
  unfold pythonAccepted
  rw [with_cost_total]
  exact Nat.add_le_add core.2.2 input

noncomputable def python (p : Nat) (a b index : Int) :
    SchoofWeightedMemo.Report (List Int) (List Int) :=
  SchoofDivisionWeightedProjection.guarded p index [] (fun _ => pythonAccepted p a b index.toNat)

def pythonBudget (height inputHeight : Nat) (index : Int) : Nat :=
  pythonAcceptedBudget height inputHeight index.toNat+
    SchoofDivisionPublicGuard.budget height index.natAbs.size

theorem python_rejected (p : Nat) (a b index : Int) (bad : SchoofDivisionPublicGuard.rejects p index) :
    python p a b index=⟨none,[],SchoofDivisionPublicGuard.cost p index,0⟩ :=
  SchoofDivisionWeightedProjection.rejected_exact p index [] _ bad

theorem python_bound (p height inputHeight : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (a b index : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    SchoofWeightedMemoBounds.total (python p a b index) ≤ pythonBudget height inputHeight index := by
  have guard := SchoofDivisionPublicGuard.cost_bound p height index.natAbs.size
    (Nat.size_le.mpr within) index (Nat.le_refl _)
  by_cases bad : SchoofDivisionPublicGuard.rejects p index
  · rw [python_rejected p a b index bad]
    change SchoofDivisionPublicGuard.cost p index ≤ pythonBudget height inputHeight index
    exact guard.trans (Nat.le_add_left _ _)
  · have large := (SchoofDivisionPublicGuard.accepted_conditions p index bad).1
    have accepted := python_accepted_bound p height inputHeight large within a b ha hb index.toNat
    unfold python
    rw [SchoofDivisionWeightedProjection.accepted_total p index [] _ bad]
    exact Nat.add_le_add accepted.2.2 guard

noncomputable def csharp (p : Nat) (a b index : Int) :
    SchoofWeightedMemo.Report (List Int) (List Int) :=
  SchoofDivisionWeightedProjection.guarded p index []
    (fun _ => SchoofDivisionWeightedEntryCore.free true p a b index.toNat)

def csharpBudget (height : Nat) (index : Int) : Nat :=
  SchoofDivisionWeightedEntryCore.freeBudget true height index.toNat+
    SchoofDivisionPublicGuard.budget height index.natAbs.size

theorem csharp_rejected (p : Nat) (a b index : Int) (bad : SchoofDivisionPublicGuard.rejects p index) :
    csharp p a b index=⟨none,[],SchoofDivisionPublicGuard.cost p index,0⟩ :=
  SchoofDivisionWeightedProjection.rejected_exact p index [] _ bad

theorem csharp_bound (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (a b index : Int) (ha : Cell p a) (hb : Cell p b) :
    SchoofWeightedMemoBounds.total (csharp p a b index) ≤ csharpBudget height index := by
  have guard := SchoofDivisionPublicGuard.cost_bound p height index.natAbs.size
    (Nat.size_le.mpr within) index (Nat.le_refl _)
  by_cases bad : SchoofDivisionPublicGuard.rejects p index
  · rw [csharp_rejected p a b index bad]
    change SchoofDivisionPublicGuard.cost p index ≤ csharpBudget height index
    exact guard.trans (Nat.le_add_left _ _)
  · have large := (SchoofDivisionPublicGuard.accepted_conditions p index bad).1
    have core := SchoofDivisionWeightedEntryCore.free_bound true p height large within a b ha hb index.toNat
    unfold csharp
    rw [SchoofDivisionWeightedProjection.accepted_total p index [] _ bad]
    exact Nat.add_le_add core.2.2 guard

noncomputable def csharpConstructed (p : Nat) (a b index : Int) :
    SchoofWeightedMemo.Report (List Int) (List Int) :=
  withCost (csharp p (a%(p:Int)) (b%(p:Int)) index) (SchoofDivisionEvenFinishWork.inputCost p a b)

theorem csharp_constructed_bound (p height inputHeight : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (a b index : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    SchoofWeightedMemoBounds.total (csharpConstructed p a b index) ≤
      csharpBudget height index+inputBudget height inputHeight := by
  have cells := SchoofDivisionEvenFinishWork.input_cells p (Fact.out : Nat.Prime p).pos a b
  have call := csharp_bound p height within _ _ index cells.1 cells.2
  have input := SchoofDivisionEvenFinishWork.input_cost_bound p inputHeight height within a b ha hb
  unfold csharpConstructed
  rw [with_cost_total]
  exact Nat.add_le_add call input

end Cryptopals.SchoofDivisionWeightedPublicFree
