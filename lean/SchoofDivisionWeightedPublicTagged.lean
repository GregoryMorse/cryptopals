import SchoofDivisionWeightedEntryCore

set_option autoImplicit false

/-! Original signed inputs through public tagged entry. Python normalizes
and prepares only after the guard. C# retained calls use constructor fields;
a fresh-constructor wrapper charges their normalization even on rejection. -/
namespace Cryptopals.SchoofDivisionWeightedPublicTagged

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning

def withCost {V R : Type} (report : SchoofWeightedMemo.Report V R) (cost : Nat) :
    SchoofWeightedMemo.Report V R :=
  ⟨report.result,report.cache,report.arithmetic+cost,report.cacheWork⟩

theorem with_cost_total {V R : Type} (report : SchoofWeightedMemo.Report V R) (cost : Nat) :
    SchoofWeightedMemoBounds.total (withCost report cost)=SchoofWeightedMemoBounds.total report+cost := by
  unfold withCost SchoofWeightedMemoBounds.total
  dsimp only
  omega

def inputBudget (height inputHeight : Nat) : Nat := 2*(inputHeight+height+1)^2+6

noncomputable def pythonAccepted (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : Int) (n : Nat) :
    SchoofWeightedMemo.Report SchoofDivisionMemo.Value (List Int) :=
  let storedA := a%(p:Int)
  let storedB := b%(p:Int)
  withCost (SchoofDivisionWeightedEntryCore.tagged false p large storedA storedB n [])
    (SchoofDivisionEvenFinishWork.inputCost p a b+
      SchoofDivisionPrimitiveWork.normalizeCost p [storedB,storedA,0,1]+
      SchoofModulusConstructionWork.inverseCost p 2)

def pythonAcceptedBudget (height inputHeight n : Nat) : Nat :=
  SchoofDivisionWeightedEntryCore.taggedBudget height (SchoofDivisionWeightedMemo.keyBits n) n 0 n+
    (inputBudget height inputHeight+SchoofDivisionPrimitiveWork.normalizeBudget height height 4+
      SchoofModulusConstructionWork.inverseBudget height)

theorem python_accepted_bound (p height inputHeight : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (within : p < 2^height) (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight)
    (n : Nat) (positive : 0 < n) (odd : n%2=1) :
    (pythonAccepted p large a b n).result=
      some (SchoofDivisionMemo.spec p (a%(p:Int)) (b%(p:Int)) (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large) n).coefficient ∧
    SchoofMemoCacheQuery.Invariant
      (SchoofDivisionMemo.spec p (a%(p:Int)) (b%(p:Int)) (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large)) (SchoofDivisionWeightedMemo.keyBits n)
      (pythonAccepted p large a b n).cache ∧
    SchoofWeightedMemoBounds.total (pythonAccepted p large a b n) ≤ pythonAcceptedBudget height inputHeight n := by
  have cells := SchoofDivisionEvenFinishWork.input_cells p (Fact.out : Nat.Prime p).pos a b
  have core := SchoofDivisionWeightedEntryCore.tagged_bound false p height (SchoofDivisionWeightedMemo.keyBits n) n
    large within (SchoofDivisionWeightedMemo.limit_bits n) _ _ cells.1 cells.2 n (Nat.le_refl n) positive odd []
    (SchoofMemoCacheQuery.empty_invariant _ _)
  have constants := SchoofDivisionBaseWork.scalar_bits p height large within
  have input := SchoofDivisionEvenFinishWork.input_cost_bound p inputHeight height within a b ha hb
  have vector := SchoofDivisionEvenFinishWork.literal_cubic_bounded p height within _ _ cells.1 cells.2
  have normalization := SchoofDivisionPrimitiveWork.normalize_cost_bound p height height 4 within _ vector
  have inverse := SchoofModulusConstructionWork.inverse_cost_bound p height (Fact.out : Nat.Prime p).pos within 2 constants.2.1
  have work := core.2.2
  simp only [keys,List.map_nil,List.toFinset_nil,Finset.card_empty] at work
  refine ⟨core.1,core.2.1,?_⟩
  unfold pythonAccepted
  rw [with_cost_total]
  exact Nat.add_le_add work (Nat.add_le_add (Nat.add_le_add input normalization) inverse)

noncomputable def python (p : Nat) [Fact (Nat.Prime p)] (a b index : Int) :
    SchoofWeightedMemo.Report SchoofDivisionMemo.Value (List Int) :=
  SchoofDivisionWeightedProjection.guarded p index []
    (fun accepted => pythonAccepted p (SchoofDivisionPublicGuard.accepted_conditions p index accepted).1 a b index.toNat)

def pythonBudget (height inputHeight : Nat) (index : Int) : Nat :=
  pythonAcceptedBudget height inputHeight index.toNat+
    SchoofDivisionPublicGuard.budget height index.natAbs.size

theorem python_rejected (p : Nat) [Fact (Nat.Prime p)] (a b index : Int)
    (bad : SchoofDivisionPublicGuard.rejects p index) :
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
  · have conditions := SchoofDivisionPublicGuard.accepted_conditions p index bad
    have natural := SchoofDivisionPublicGuard.accepted_natural p index bad
    have accepted := python_accepted_bound p height inputHeight conditions.1 within a b ha hb index.toNat natural.1 natural.2.1
    unfold python
    rw [SchoofDivisionWeightedProjection.accepted_total p index [] _ bad]
    exact Nat.add_le_add accepted.2.2 guard

noncomputable def csharp (p : Nat) [Fact (Nat.Prime p)] (a b index : Int)
    (cache : Cache SchoofDivisionMemo.Value) :
    SchoofWeightedMemo.Report SchoofDivisionMemo.Value (List Int) :=
  SchoofDivisionWeightedProjection.guarded p index cache
    (fun accepted => SchoofDivisionWeightedEntryCore.tagged true p
      (SchoofDivisionPublicGuard.accepted_conditions p index accepted).1 a b index.toNat cache)

def csharpBudget (height bits limit initial : Nat) (index : Int) : Nat :=
  SchoofDivisionWeightedEntryCore.taggedBudget height bits limit initial index.toNat+
    SchoofDivisionPublicGuard.budget height index.natAbs.size

theorem csharp_rejected (p : Nat) [Fact (Nat.Prime p)] (a b index : Int) (cache : Cache SchoofDivisionMemo.Value)
    (bad : SchoofDivisionPublicGuard.rejects p index) :
    csharp p a b index cache=⟨none,cache,SchoofDivisionPublicGuard.cost p index,0⟩ :=
  SchoofDivisionWeightedProjection.rejected_exact p index cache _ bad

theorem csharp_accepted_bound (p height bits limit : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (within : p < 2^height) (limitBits : limit.size ≤ bits) (a b index : Int)
    (ha : Cell p a) (hb : Cell p b) (accepted : ¬ SchoofDivisionPublicGuard.rejects p index)
    (selected : index.toNat ≤ limit) (cache : Cache SchoofDivisionMemo.Value)
    (invariant : SchoofMemoCacheQuery.Invariant
      (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large)) bits cache) :
    (csharp p a b index cache).result=
      some (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large) index.toNat).coefficient ∧
    SchoofMemoCacheQuery.Invariant
      (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large)) bits (csharp p a b index cache).cache ∧
    SchoofWeightedMemoBounds.total (csharp p a b index cache) ≤
      csharpBudget height bits limit (keys cache).card index := by
  have natural := SchoofDivisionPublicGuard.accepted_natural p index accepted
  have core := SchoofDivisionWeightedEntryCore.tagged_bound true p height bits limit large within limitBits
    a b ha hb index.toNat selected natural.1 natural.2.1 cache invariant
  have output := SchoofDivisionWeightedProjection.accepted_exact p index cache
    (fun valid => SchoofDivisionWeightedEntryCore.tagged true p
      (SchoofDivisionPublicGuard.accepted_conditions p index valid).1 a b index.toNat cache) accepted
  have guard := SchoofDivisionPublicGuard.cost_bound p height index.natAbs.size (Nat.size_le.mpr within) index (Nat.le_refl _)
  refine ⟨?_,?_,?_⟩
  · unfold csharp
    rw [output]
    exact core.1
  · unfold csharp
    rw [output]
    exact core.2.1
  · unfold csharp
    rw [SchoofDivisionWeightedProjection.accepted_total p index cache _ accepted]
    exact Nat.add_le_add core.2.2 guard

noncomputable def csharpConstructed (p : Nat) [Fact (Nat.Prime p)] (a b index : Int) :
    SchoofWeightedMemo.Report SchoofDivisionMemo.Value (List Int) :=
  withCost (csharp p (a%(p:Int)) (b%(p:Int)) index []) (SchoofDivisionEvenFinishWork.inputCost p a b)

theorem csharp_constructed_bound (p height inputHeight : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (a b index : Int)
    (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    SchoofWeightedMemoBounds.total (csharpConstructed p a b index) ≤
      csharpBudget height (SchoofDivisionWeightedMemo.keyBits index.toNat) index.toNat 0 index+
        inputBudget height inputHeight := by
  have cells := SchoofDivisionEvenFinishWork.input_cells p (Fact.out : Nat.Prime p).pos a b
  have input := SchoofDivisionEvenFinishWork.input_cost_bound p inputHeight height within a b ha hb
  have callBound : SchoofWeightedMemoBounds.total (csharp p (a%(p:Int)) (b%(p:Int)) index []) ≤
      csharpBudget height (SchoofDivisionWeightedMemo.keyBits index.toNat) index.toNat 0 index := by
    by_cases bad : SchoofDivisionPublicGuard.rejects p index
    · rw [csharp_rejected p _ _ index [] bad]
      change SchoofDivisionPublicGuard.cost p index ≤ _
      have guard := SchoofDivisionPublicGuard.cost_bound p height index.natAbs.size (Nat.size_le.mpr within) index (Nat.le_refl _)
      exact guard.trans (Nat.le_add_left _ _)
    · have bound := csharp_accepted_bound p height _ index.toNat large within (SchoofDivisionWeightedMemo.limit_bits index.toNat)
        _ _ index cells.1 cells.2 bad (Nat.le_refl _) [] (SchoofMemoCacheQuery.empty_invariant _ _)
      simpa only [keys,List.map_nil,List.toFinset_nil,Finset.card_empty] using bound.2.2
  unfold csharpConstructed
  rw [with_cost_total]
  exact Nat.add_le_add callBound input

end Cryptopals.SchoofDivisionWeightedPublicTagged
