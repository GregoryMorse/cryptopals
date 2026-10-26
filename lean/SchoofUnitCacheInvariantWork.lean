import SchoofUnitCacheQueryWork

set_option autoImplicit false

/-! Every inserted unit is justified by its generated inverse attempt.
The cache remains unique, bounded and tied to the exact component norm. -/
namespace Cryptopals.SchoofUnitCacheInvariantWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofCubicCacheWork
open SchoofUnitCacheLookupWork SchoofUnitCacheQueryWork

structure Invariant (p height width : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (entries : List Value) : Prop where
  distinct : entries.Nodup
  good : ∀ entry ∈ entries, GoodValue p height width entry
  unit : ∀ entry ∈ entries,
    sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic entry) (initial++[1])=[1]

theorem empty (p height width : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) :
    Invariant p height width initial cubic [] := by
  exact ⟨by simp,by simp,by simp⟩

theorem insert (p height width : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (entries : List Value) (valid : Invariant p height width initial cubic entries)
    (value : Value) (fresh : value ∉ entries) (good : GoodValue p height width value)
    (unit : sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1]) :
    Invariant p height width initial cubic (value::entries) := by
  refine ⟨List.nodup_cons.mpr ⟨fresh,valid.distinct⟩,?_,?_⟩
  · intro entry member
    rcases List.mem_cons.mp member with rfl | old
    · exact good
    · exact valid.good entry old
  · intro entry member
    rcases List.mem_cons.mp member with rfl | old
    · exact unit
    · exact valid.unit entry old

theorem reference_frame (p height width : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (value : Value) (good : GoodValue p height width value) (entries : List Value)
    (valid : Invariant p height width initial cubic entries) :
    Invariant p height width initial cubic (reference p initial cubic value entries).2 ∧
      (reference p initial cubic value entries).2.length ≤ entries.length+1 := by
  by_cases zero : value=([],[])
  · simp only [reference,ite_eq_left zero]
    exact ⟨valid,by omega⟩
  · by_cases present : value ∈ entries
    · simp only [reference,ite_eq_right zero,ite_eq_left present]
      exact ⟨valid,by omega⟩
    · by_cases unit : sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1]
      · simp only [reference,ite_eq_right zero,ite_eq_right present,ite_eq_left unit]
        exact ⟨insert p height width initial cubic entries valid value present good unit,by simp⟩
      · simp only [reference,ite_eq_right zero,ite_eq_right present,ite_eq_right unit]
        exact ⟨valid,by omega⟩

theorem reference_retains (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (value : Value) (entries : List Value) (entry : Value) (member : entry ∈ entries) :
    entry ∈ (reference p initial cubic value entries).2 := by
  unfold reference
  split
  · exact member
  · split
    · exact member
    · split
      · exact List.mem_cons_of_mem value member
      · exact member

theorem reference_false_unit (p height width : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (value : Value) (entries : List Value) (valid : Invariant p height width initial cubic entries)
    (returned : (reference p initial cubic value entries).1=some false) :
    sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1] := by
  by_cases zero : value=([],[])
  · simp only [reference,ite_eq_left zero] at returned
    cases returned
  · by_cases present : value ∈ entries
    · exact valid.unit value present
    · by_cases unit : sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1]
      · exact unit
      · simp only [reference,ite_eq_right zero,ite_eq_right present,ite_eq_right unit] at returned
        cases returned

theorem reference_none_entries (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (value : Value) (entries : List Value) (failed : (reference p initial cubic value entries).1=none) :
    (reference p initial cubic value entries).2=entries := by
  by_cases zero : value=([],[])
  · simp only [reference,ite_eq_left zero]
  · by_cases present : value ∈ entries
    · simp only [reference,ite_eq_right zero,ite_eq_left present]
    · by_cases unit : sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1]
      · simp only [reference,ite_eq_right zero,ite_eq_right present,ite_eq_left unit] at failed
        cases failed
      · simp only [reference,ite_eq_right zero,ite_eq_right present,ite_eq_right unit]

theorem run_frame (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (value : Value) (good : GoodValue p height width value) (state : State)
    (correct : Correct p initial cubic state) (entries : List Value)
    (valid : Invariant p height width initial cubic entries) :
    Invariant p height width initial cubic (run csharp p initial cubic initialValid positive value state entries).entries ∧
      (run csharp p initial cubic initialValid positive value state entries).entries.length ≤ entries.length+1 := by
  have projection := congrArg Prod.snd (erasure csharp p initial cubic initialValid positive value state entries correct)
  change (run csharp p initial cubic initialValid positive value state entries).entries=
    (reference p initial cubic value entries).2 at projection
  rw [projection]
  exact reference_frame p height width initial cubic value good entries valid

theorem run_retains (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (value : Value) (state : State) (correct : Correct p initial cubic state)
    (entries : List Value) (entry : Value) (member : entry ∈ entries) :
    entry ∈ (run csharp p initial cubic initialValid positive value state entries).entries := by
  have projection := congrArg Prod.snd (erasure csharp p initial cubic initialValid positive value state entries correct)
  change (run csharp p initial cubic initialValid positive value state entries).entries=
    (reference p initial cubic value entries).2 at projection
  rw [projection]
  exact reference_retains p initial cubic value entries entry member

theorem run_false_unit (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (value : Value) (state : State) (correct : Correct p initial cubic state)
    (entries : List Value) (valid : Invariant p height width initial cubic entries)
    (returned : (run csharp p initial cubic initialValid positive value state entries).result=some false) :
    sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1] := by
  have projection := congrArg Prod.fst (erasure csharp p initial cubic initialValid positive value state entries correct)
  exact reference_false_unit p height width initial cubic value entries valid (projection.symm.trans returned)

theorem run_none_entries (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (value : Value) (state : State) (correct : Correct p initial cubic state) (entries : List Value)
    (failed : (run csharp p initial cubic initialValid positive value state entries).result=none) :
    (run csharp p initial cubic initialValid positive value state entries).entries=entries := by
  have projection := erasure csharp p initial cubic initialValid positive value state entries correct
  have resultEq := congrArg Prod.fst projection
  have entriesEq := congrArg Prod.snd projection
  exact entriesEq.trans (reference_none_entries p initial cubic value entries (resultEq.symm.trans failed))

end Cryptopals.SchoofUnitCacheInvariantWork
