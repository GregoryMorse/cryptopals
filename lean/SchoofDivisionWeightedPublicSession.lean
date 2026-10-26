import SchoofDivisionWeightedSession

set_option autoImplicit false

/-! Public C# calls executed in order on the same tagged cache. The selected
list is supplied literally, including repetitions; its selection bound is
a later counter theorem. Fresh construction is charged exactly once. -/
namespace Cryptopals.SchoofDivisionWeightedPublicSession

open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning
open SchoofWeightedReportSequence
open SchoofCanonicalCoefficients

noncomputable def step (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (n : Nat)
    (cache : Cache SchoofDivisionMemo.Value) :=
  SchoofDivisionWeightedPublicTagged.csharp p a b (n:Int) cache

noncomputable def run (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (indices : List Nat) (cache : Cache SchoofDivisionMemo.Value) :=
  collect (step p a b) indices cache

def fee (p n : Nat) : Nat := 64+SchoofDivisionPublicGuard.cost p (n:Int)

theorem step_decoration (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : Int) (n : Nat) (positive : 0 < n) (odd : n%2=1)
    (cache : Cache SchoofDivisionMemo.Value)
    (returned : (SchoofDivisionWeightedMemo.tagged true p a b (SchoofDivisionEvenFinishWork.half p large)
      (n+1) n cache).result=some (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large) n)) :
    step p a b n cache=decorate
      (SchoofDivisionWeightedMemo.tagged true p a b (SchoofDivisionEvenFinishWork.half p large) (n+1) n cache)
      SchoofTorsionRing.Tagged.coefficient (fee p n) := by
  have accepted := SchoofDivisionPublicGuard.natural_index_accepted p n large positive odd
  have noY := SchoofDivisionWeightedProjection.tagged_spec_no_y p a b _
    (SchoofDivisionEvenFinishWork.half_law p large) n positive odd
  unfold step SchoofDivisionWeightedPublicTagged.csharp
  rw [SchoofDivisionWeightedProjection.accepted_exact p (n:Int) cache _ accepted]
  unfold SchoofDivisionWeightedEntryCore.tagged SchoofDivisionWeightedProjection.projectTagged
  simp only [Int.toNat_natCast,returned,Option.bind_some,noY,Bool.false_eq_true,↓reduceIte,
    Option.isSome_some,decorate,Option.map_some,fee,Nat.add_assoc]

def budget (height bits limit initial : Nat) (indices : List Nat) : Nat :=
  SchoofWeightedMemoBounds.sessionBudget false initial bits
    (SchoofDivisionMemoAssemblyWork.taggedBudget height bits limit) indices+
    (indices.map (fun n => 64+SchoofDivisionPublicGuard.budget height n.size)).sum

theorem run_bound (p height bits limit : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (limitBits : limit.size ≤ bits)
    (a b : Int) (ha : Cell p a) (hb : Cell p b)
    (indices : List Nat) (selected : ∀ n ∈ indices, n ≤ limit)
    (positive : ∀ n ∈ indices, 0 < n) (odd : ∀ n ∈ indices, n%2=1)
    (cache : Cache SchoofDivisionMemo.Value)
    (invariant : SchoofMemoCacheQuery.Invariant
      (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large)) bits cache) :
    (run p a b indices cache).result=some
      (indices.map (fun n => (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large) n).coefficient)) ∧
    SchoofMemoCacheQuery.Invariant
      (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large)) bits (run p a b indices cache).cache ∧
    SchoofWeightedMemoBounds.total (run p a b indices cache) ≤ budget height bits limit (keys cache).card indices := by
  let half := SchoofDivisionEvenFinishWork.half p large
  let spec := SchoofDivisionMemo.spec p a b half (SchoofDivisionEvenFinishWork.half_law p large)
  let privateStep := fun n state => SchoofDivisionWeightedMemo.tagged true p a b half (n+1) n state
  let valid := SchoofMemoCacheQuery.Invariant spec bits
  have success : ∀ n ∈ indices, ∀ state, valid state →
      (privateStep n state).result=some (spec n) ∧ valid (privateStep n state).cache := by
    intro n member state stateValid
    have core := SchoofDivisionWeightedMemo.tagged_bound true p height bits limit large within limitBits
      a b half ha hb (SchoofDivisionEvenFinishWork.half_canonical p large)
      (SchoofDivisionEvenFinishWork.half_law p large) n (selected n member) state stateValid
    exact ⟨core.1,core.2.1⟩
  have decoration := decorated_sequence privateStep (step p a b) SchoofTorsionRing.Tagged.coefficient
    (fee p) spec valid indices success
    (fun n member state stateValid => step_decoration p large a b n (positive n member) (odd n member)
      state (success n member state stateValid).1) cache invariant
  have total := decorated_total privateStep (step p a b) SchoofTorsionRing.Tagged.coefficient
    (fee p) spec valid indices success
    (fun n member state stateValid => step_decoration p large a b n (positive n member) (odd n member)
      state (success n member state stateValid).1) cache invariant
  have privateReport := SchoofDivisionWeightedSession.bound true p height bits limit large within limitBits
    a b half ha hb (SchoofDivisionEvenFinishWork.half_canonical p large)
    (SchoofDivisionEvenFinishWork.half_law p large) indices selected cache invariant
  have fees : (indices.map (fee p)).sum ≤
      (indices.map (fun n => 64+SchoofDivisionPublicGuard.budget height n.size)).sum := by
    apply List.sum_le_sum
    intro n member
    have guard := SchoofDivisionPublicGuard.cost_bound p height n.size (Nat.size_le.mpr within) (n:Int)
      (by simp only [Int.natAbs_natCast]; exact Nat.le_refl _)
    exact Nat.add_le_add_left guard 64
  refine ⟨?_,?_,?_⟩
  · unfold run
    rw [decoration.2]
  · unfold run
    rw [decoration.2]
    exact privateReport.2.1
  · change SchoofWeightedMemoBounds.total (collect (step p a b) indices cache) ≤ _
    rw [total]
    exact Nat.add_le_add privateReport.2.2 fees

noncomputable def constructed (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (indices : List Nat) :=
  SchoofDivisionWeightedPublicTagged.withCost (run p (a%(p:Int)) (b%(p:Int)) indices [])
    (SchoofDivisionEvenFinishWork.inputCost p a b)

theorem constructed_bound (p height inputHeight bits limit : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (limitBits : limit.size ≤ bits)
    (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight)
    (indices : List Nat) (selected : ∀ n ∈ indices, n ≤ limit)
    (positive : ∀ n ∈ indices, 0 < n) (odd : ∀ n ∈ indices, n%2=1) :
    SchoofWeightedMemoBounds.total (constructed p a b indices) ≤
      budget height bits limit 0 indices+SchoofDivisionWeightedPublicTagged.inputBudget height inputHeight := by
  have cells := SchoofDivisionEvenFinishWork.input_cells p (Fact.out : Nat.Prime p).pos a b
  have core := run_bound p height bits limit large within limitBits _ _ cells.1 cells.2
    indices selected positive odd [] (SchoofMemoCacheQuery.empty_invariant _ _)
  have input := SchoofDivisionEvenFinishWork.input_cost_bound p inputHeight height within a b ha hb
  have work := core.2.2
  simp only [keys,List.map_nil,List.toFinset_nil,Finset.card_empty] at work
  unfold constructed
  rw [SchoofDivisionWeightedPublicTagged.with_cost_total]
  exact Nat.add_le_add work input

end Cryptopals.SchoofDivisionWeightedPublicSession
