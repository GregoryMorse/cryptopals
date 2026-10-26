import SchoofUnitCacheLookupWork
import SchoofPairPrimitiveMeaning

set_option autoImplicit false

/-! The zero/unit query executes a generated norm and checked inverse on
a fresh nonzero input. Failed attempts retain their arithmetic/reducer work;
only successful checked units enter the immutable reference cache. -/
namespace Cryptopals.SchoofUnitCacheQueryWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofCubicCacheWork
open SchoofUnitCacheLookupWork

structure Report where
  result : Option Bool
  state : State
  entries : List Value
  cost : Nat

noncomputable def run (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (value : Value) (state : State) (entries : List Value) : Report :=
  let zeroWork := equalityCost value ([],[])
  if value=([],[]) then ⟨some true,state,entries,zeroWork+4⟩ else
    let looked := search value entries
    if looked.hit then ⟨some false,state,entries,zeroWork+looked.cost+4⟩ else
      let norm := SchoofPairNormWork.step csharp p initial cubic value state
      let answer := SchoofNormInverseWork.result csharp p initial norm.value initialValid positive
        (SchoofPairNormWork.step_normalized csharp p (Fact.out : Nat.Prime p).pos initial cubic value state)
      let inverseWork := SchoofNormInverseWork.cost csharp p initial norm.value initialValid positive
        (SchoofPairNormWork.step_normalized csharp p (Fact.out : Nat.Prime p).pos initial cubic value state)
      let reachedWork := zeroWork+looked.cost+norm.cost+inverseWork+8
      match answer with
      | none => ⟨none,norm.state,entries,reachedWork⟩
      | some _ => ⟨some false,norm.state,value::entries,reachedWork+copyCost value⟩

noncomputable def reference (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (value : Value) (entries : List Value) : Option Bool × List Value :=
  if value=([],[]) then (some true,entries)
  else if value ∈ entries then (some false,entries)
  else if sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1] then
    (some false,value::entries)
  else (none,entries)

def budget (height degree width count : Nat) : Nat :=
  equalityBudget height width+searchBudget height width count+
    SchoofPairNormWork.budget height degree width+SchoofNormInverseWork.budget height degree+
    (2*width+4)+8

theorem zero_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (state : State) (entries : List Value) :
    run csharp p initial cubic initialValid positive ([],[]) state entries=
      ⟨some true,state,entries,equalityCost ([],[]) ([],[])+4⟩ := by
  simp only [run,↓reduceIte]

theorem hit_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (value : Value) (state : State) (entries : List Value)
    (nonzero : value≠([],[])) (present : value ∈ entries) :
    run csharp p initial cubic initialValid positive value state entries=
      ⟨some false,state,entries,equalityCost value ([],[])+(search value entries).cost+4⟩ := by
  have hit := (search_hit_iff value entries).mpr present
  simp only [run,ite_eq_right nonzero,hit,↓reduceIte]

theorem erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (value : Value) (state : State) (entries : List Value) (correct : Correct p initial cubic state) :
    ((run csharp p initial cubic initialValid positive value state entries).result,
      (run csharp p initial cubic initialValid positive value state entries).entries)=
        reference p initial cubic value entries := by
  by_cases zero : value=([],[])
  · simp only [run,reference,ite_eq_left zero]
  · by_cases present : value ∈ entries
    · rw [hit_exact csharp p initial cubic initialValid positive value state entries zero present]
      simp only [reference,ite_eq_right zero,ite_eq_left present]
    · have miss := (search_miss_iff value entries).mpr present
      let norm := SchoofPairNormWork.step csharp p initial cubic value state
      have meaning := SchoofPairNormWork.value_manual csharp p initial cubic initialValid value state correct
      have law := SchoofNormInverseWork.result_isSome_iff_unit csharp p initial norm.value initialValid positive
        (SchoofPairNormWork.step_normalized csharp p (Fact.out : Nat.Prime p).pos initial cubic value state)
      cases found : SchoofNormInverseWork.result csharp p initial norm.value initialValid positive
          (SchoofPairNormWork.step_normalized csharp p (Fact.out : Nat.Prime p).pos initial cubic value state) with
      | none =>
          have nonunit : sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])≠[1] := by
            intro unit
            have actualUnit : sourceMonicGcd p norm.value (initial++[1])=[1] := by rw [meaning]; exact unit
            have alive := law.mpr actualUnit
            rw [found] at alive
            exact Bool.noConfusion alive
          dsimp only [norm] at found
          simp only [run,ite_eq_right zero,miss,Bool.false_eq_true,↓reduceIte,found,
            reference,ite_eq_right present,ite_eq_right nonunit]
      | some inverse =>
          have unit : sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1] := by
            have alive : (SchoofNormInverseWork.result csharp p initial norm.value initialValid positive
              (SchoofPairNormWork.step_normalized csharp p (Fact.out : Nat.Prime p).pos initial cubic value state)).isSome := by
              rw [found]
              rfl
            have actualUnit := law.mp alive
            rwa [meaning] at actualUnit
          dsimp only [norm] at found
          simp only [run,ite_eq_right zero,miss,Bool.false_eq_true,↓reduceIte,found,
            reference,ite_eq_right present,ite_eq_left unit]

theorem state_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (value : Value) (state : State) (entries : List Value) (correct : Correct p initial cubic state) :
    Correct p initial cubic (run csharp p initial cubic initialValid positive value state entries).state := by
  have norm := SchoofPairNormWork.step_correct csharp p initial cubic initialValid value state correct
  unfold run
  split
  · exact correct
  · try dsimp only
    split
    · exact correct
    · try dsimp only
      split <;> exact norm

theorem closed (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (degreeBound : initial.length ≤ width) (cubicBound : SchoofSignedProductWork.Bounded height width cubic)
    (value : Value) (good : GoodValue p height width value) (state : State)
    (valid : BoundedState p height width state) (entries : List Value)
    (entriesGood : ∀ entry ∈ entries, GoodValue p height width entry) :
    BoundedState p height width (run csharp p initial cubic initialValid positive value state entries).state ∧
    (run csharp p initial cubic initialValid positive value state entries).cost+
      potential height initial.length width (run csharp p initial cubic initialValid positive value state entries).state ≤
      budget height initial.length width entries.length+potential height initial.length width state := by
  have zeroWork := zero_cost_bound p height width (Fact.out : Nat.Prime p).pos within value good
  have lookupWork := search_cost_bound p height width (Fact.out : Nat.Prime p).pos within value good entries entriesGood
  have copyWork := copy_cost_bound height width value good.2
  let norm := SchoofPairNormWork.step csharp p initial cubic value state
  have normWork := SchoofPairNormWork.step_closed csharp p height width (Fact.out : Nat.Prime p).one_lt within
    initial cubic initialValid degreeBound (by omega) cubicBound value state good.2 valid
  have inverseWork := SchoofNormInverseWork.cost_bound csharp p initial norm.value initialValid positive
    (SchoofPairNormWork.step_normalized csharp p (Fact.out : Nat.Prime p).pos initial cubic value state)
    height within (SchoofPairNormWork.step_length csharp p initial cubic value state)
  have inverseBound := inverseWork
  have normBound := normWork.2.2
  change norm.cost+potential height initial.length width norm.state ≤
    SchoofPairNormWork.budget height initial.length width+potential height initial.length width state at normBound
  dsimp only [norm] at inverseBound normBound
  unfold run
  split
  · refine ⟨valid,?_⟩
    unfold budget
    try dsimp only
    omega
  · try dsimp only
    split
    · refine ⟨valid,?_⟩
      unfold budget
      try dsimp only
      omega
    · try dsimp only
      split
      · refine ⟨normWork.2.1,?_⟩
        unfold budget
        try dsimp only
        omega
      · refine ⟨normWork.2.1,?_⟩
        unfold budget
        try dsimp only
        omega

end Cryptopals.SchoofUnitCacheQueryWork
