import SchoofUnitCacheInvariantWork

set_option autoImplicit false

/-! A checked unit norm excludes zero at every compatible curve point,
for either ordinate sign. Successful source-cache replies refine the field
zero predicate without supplying a successful inverse or scan result. -/
namespace Cryptopals.SchoofUnitCacheMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofCubicCacheWork
open SchoofUnitCacheLookupWork SchoofUnitCacheQueryWork SchoofUnitCacheInvariantWork
open SchoofPairPowerMeaning SchoofPairPrimitiveMeaning

variable {K : Type*} [Field K]

theorem zero_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) :
    evaluatePair p hom x y ([],[])=0 := by
  simp [evaluatePair,polyAt,SchoofFixedCanonicalArrays.denote,castCoefficients,fromCoefficients_empty]

theorem unit_nonzero (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : (SchoofFixedCanonicalArrays.denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x cubic) (value : Value)
    (unit : sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1]) :
    evaluatePair p hom x y value≠0 := by
  have normNonzero := SchoofIntegerCertificate.sourceMonicGcd_one_excludes_shared_root p hom
    (initial++[1]) (SchoofPairNormWork.manual p initial cubic value) x unit root
  intro zero
  apply normNonzero
  change polyAt p hom x (SchoofPairNormWork.manual p initial cubic value)=0
  rw [manual_norm_at p hom x initial cubic initialValid root,← curve]
  change polyAt p hom x value.1+polyAt p hom x value.2*y=0 at zero
  calc
    _ = (polyAt p hom x value.1+polyAt p hom x value.2*y)*
        (polyAt p hom x value.1-polyAt p hom x value.2*y) := by ring
    _ = 0 := by rw [zero,zero_mul]

theorem unit_either_sign (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : (SchoofFixedCanonicalArrays.denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x cubic) (value : Value)
    (unit : sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1]) :
    evaluatePair p hom x y value≠0 ∧ evaluatePair p hom x (-y) value≠0 :=
  ⟨unit_nonzero p hom x y initial cubic initialValid root curve value unit,
    unit_nonzero p hom x (-y) initial cubic initialValid root (by simpa only [neg_mul_neg] using curve) value unit⟩

theorem reference_sound (p height width : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : (SchoofFixedCanonicalArrays.denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x cubic) (value : Value)
    (entries : List Value) (valid : Invariant p height width initial cubic entries) (result : Bool)
    (returned : (reference p initial cubic value entries).1=some result) :
    evaluatePair p hom x y value=0 ↔ result=true := by
  by_cases zero : value=([],[])
  · have selected : result=true := (Option.some.inj (by simpa only [reference,ite_eq_left zero] using returned)).symm
    rw [selected,zero,zero_at]
    simp
  · by_cases present : value ∈ entries
    · have selected : result=false := (Option.some.inj (by simpa only [reference,ite_eq_right zero,ite_eq_left present] using returned)).symm
      have nonzero := unit_nonzero p hom x y initial cubic initialValid root curve value (valid.unit value present)
      simp only [selected,nonzero,Bool.false_eq_true]
    · by_cases unit : sourceMonicGcd p (SchoofPairNormWork.manual p initial cubic value) (initial++[1])=[1]
      · have selected : result=false := (Option.some.inj (by
          simpa only [reference,ite_eq_right zero,ite_eq_right present,ite_eq_left unit] using returned)).symm
        have nonzero := unit_nonzero p hom x y initial cubic initialValid root curve value unit
        simp only [selected,nonzero,Bool.false_eq_true]
      · simp only [reference,ite_eq_right zero,ite_eq_right present,ite_eq_right unit] at returned
        cases returned

theorem run_sound (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial) (positive : 0 < initial.length)
    (root : (SchoofFixedCanonicalArrays.denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x cubic) (value : Value) (state : State)
    (correct : Correct p initial cubic state) (entries : List Value)
    (valid : Invariant p height width initial cubic entries) (result : Bool)
    (returned : (run csharp p initial cubic initialValid positive value state entries).result=some result) :
    evaluatePair p hom x y value=0 ↔ result=true := by
  have projection := congrArg Prod.fst (erasure csharp p initial cubic initialValid positive value state entries correct)
  exact reference_sound p height width hom x y initial cubic initialValid root curve value entries valid result
    (projection.symm.trans returned)

end Cryptopals.SchoofUnitCacheMeaning
