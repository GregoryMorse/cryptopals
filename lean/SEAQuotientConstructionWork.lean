import SEAQuotientReductionWork
import SchoofModulusConstructionWork

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Actual monic eta-fiber adapter construction. Python computes the
leading inverse and coefficient map once; CSharp retains the already
validated fiber. The reciprocal seed is proved from the original monic
array, not accepted as a cache certificate. -/
namespace Cryptopals.SEAQuotientConstructionWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofModularProductWork

def fresh : Cache := ⟨[1],by decide⟩

theorem fresh_bounded (p width : Nat) [Fact (Nat.Prime p)] (positive : 0 < width) :
    StateBound p width fresh := by
  refine ⟨?_,by change 1 ≤ 2*width; omega⟩
  intro value member
  have equal : value=1 := List.mem_singleton.mp member
  rw [equal]
  exact ⟨by decide,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩

theorem fresh_reciprocal (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :
    Reciprocal p initial fresh := SchoofNewtonCacheLifecycle.reset_reciprocal p initial

theorem inverse_one (p : Nat) [Fact (Nat.Prime p)] :
    SchoofReferenceProductWork.inverse p 1 (by simp)=1 := by
  have law := SchoofReferenceProductWork.inverse_law p 1 (by simp)
  simp only [Int.cast_one,_root_.one_mul] at law
  have equal := (ZMod.intCast_eq_intCast_iff' (SchoofReferenceProductWork.inverse p 1 (by simp)) 1 p).mp
    (by simpa only [Int.cast_one] using law)
  rw [cell_reduced p _ (SchoofReferenceProductWork.inverse_canonical p 1 (by simp)),
    cell_reduced p 1 ⟨by decide,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩] at equal
  exact equal

theorem python_monic_output (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) :
    SchoofModulusConstructionWork.output false p initial 1 (by simp)=initial++[1] := by
  rw [SchoofModulusConstructionWork.output_encoding]
  unfold SchoofModulusConstructionWork.low SchoofModulusConstructionWork.scaledLow
  rw [inverse_one,SchoofReductionDispatchWork.unit_normalization p initial valid]

structure Report where
  modulus : List Int
  cache : Cache
  cost : Nat

noncomputable def execute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) : Report :=
  if csharp then ⟨initial++[1],fresh,2⟩ else
    ⟨SchoofModulusConstructionWork.output false p initial 1 (by simp),fresh,
      SchoofModulusConstructionWork.cost false p initial 1 (by simp)+1⟩

def budget (height degree : Nat) : Nat :=
  SchoofModulusConstructionWork.budget false height (degree+1)+2

theorem output_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) : (execute csharp p initial).modulus=initial++[1] := by
  cases csharp
  · exact python_monic_output p initial valid
  · rfl

theorem output_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) :
    normalizeFieldArray p (execute csharp p initial).modulus=(execute csharp p initial).modulus := by
  rw [output_exact csharp p initial valid]
  exact SchoofModulusConstructionWork.monic_array_normalized p (Fact.out : Nat.Prime p).one_lt initial valid

theorem output_monic_degree (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) :
    (denote p (execute csharp p initial).modulus).Monic ∧
      (execute csharp p initial).modulus.length=initial.length+1 := by
  rw [output_exact csharp p initial valid]
  exact ⟨SEAQuotientReductionWork.modulus_monic p initial valid,by simp⟩

theorem cache_from_input (csharp : Bool) (p width : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (positive : 0 < width) :
    StateBound p width (execute csharp p initial).cache ∧
      Reciprocal p initial (execute csharp p initial).cache := by
  cases csharp <;> exact ⟨fresh_bounded p width positive,fresh_reciprocal p initial⟩

theorem complete_cost (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (valid : Canonical p initial) :
    (execute csharp p initial).cost ≤ budget height initial.length := by
  have parent := SchoofFastReducerWork.modulus_canonical p (Fact.out : Nat.Prime p).one_lt initial valid
  have bounded := canonical_bounded p height (initial.length+1) within (initial++[1]) parent (by simp)
  have python := SchoofModulusConstructionWork.cost_bound false p height (initial.length+1)
    within initial 1 (by simp) bounded
  cases csharp
  · change SchoofModulusConstructionWork.cost false p initial 1 _+1 ≤ _
    unfold budget
    omega
  · change 2 ≤ _
    unfold budget
    omega

end Cryptopals.SEAQuotientConstructionWork
