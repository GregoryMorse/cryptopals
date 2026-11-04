import SEAKernelGcdLoopWork
import SEAElkiesPartialWork
import SchoofModulusConstructionWork

set_option autoImplicit false
set_option Elab.async false

/-! If the derivative is empty, the source gcd scales the original monic
kernel directly. Its interior coefficients can still be raw signed
integers. The manual inverse of the leading one, fast product and final
reduction are included; no eager normalization of the gcd inputs is added. -/
namespace Cryptopals.SEAKernelGcdRawFinish

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients

def kernel (low : List Int) : List Int := low++[1]

def canonicalKernel (p : Nat) (low : List Int) : List Int := reduceIntegerCoefficients p low++[1]

structure Report where
  values : List Int
  work : Nat

def compute (skip : Bool) (p : Nat) (low : List Int) : Report :=
  ⟨multiplyIntegerLoops p (kernel low) [1],
    EuclidInverseWork.wrapperCost 1 p+SchoofKaratsubaBitBudget.normalizedCost skip p (kernel low) [1]+5⟩

def budget (p coefficientBits length : Nat) : Nat :=
  EuclidInverseWork.inverseBudget p.size+
    SchoofKaratsubaBitBudget.quadraticBudget p (List.replicate length 0) [1] coefficientBits 1+5

theorem normalize_kernel (p : Nat) (oneLt : 1<p) (low : List Int) :
    normalizeFieldArray p (kernel low)=canonicalKernel p low := by
  have leading : (1 : Int)%(p : Int)=1 := Int.emod_eq_of_lt (by omega) (by exact_mod_cast oneLt)
  change trimIntegerHighZeros ((low++[1]).map (fun value => value%(p : Int)))=_
  rw [List.map_append]
  simp only [List.map_cons,List.map_nil,leading]
  exact SchoofModulusConstructionWork.trim_append_one _

theorem canonical_normalized (p : Nat) (oneLt : 1<p) (low : List Int) :
    normalizeFieldArray p (canonicalKernel p low)=canonicalKernel p low :=
  SchoofModulusConstructionWork.monic_array_normalized p oneLt (reduceIntegerCoefficients p low)
    (mapped_canonical p (by omega) low)

theorem canonical_length (p : Nat) (low : List Int) : (canonicalKernel p low).length=low.length+1 := by
  simp only [canonicalKernel,reduceIntegerCoefficients,List.length_append,List.length_map,List.length_singleton]

theorem multiply_one_value (p : Nat) [Fact (Nat.Prime p)] (values : List Int) :
    multiplyIntegerLoops p values [1]=normalizeFieldArray p values := by
  have one : fromCoefficients (castCoefficients p [1])=1 := by
    simp [castCoefficients,fromCoefficients_cons,fromCoefficients_empty]
  have meaning := multiplyIntegerLoops_correct p values [1]
  rw [one,_root_.mul_one] at meaning
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ meaning
  rw [normalizeFieldArray_multiplyIntegerLoops] at arrays
  exact arrays

theorem inverse_choice_one (p : Nat) [Fact (Nat.Prime p)] (nonzero : ((1 : Int) : ZMod p)≠0) :
    (manualInverseInt_correct p 1 nonzero).choose=1 := by
  let witness := manualInverseInt_correct p 1 nonzero
  have canonical := SchoofDivisionWrapperWork.manual_inverse_canonical p (Fact.out : Nat.Prime p).pos
    1 witness.choose witness.choose_spec.1
  apply SEAElkiesPartialWork.canonical_int_eq p _ _ canonical
    ⟨by omega,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩
  simpa only [Int.cast_one,_root_.one_mul] using witness.choose_spec.2

theorem manual_inverse_one (p : Nat) [Fact (Nat.Prime p)] : manualInverseInt p 1=some 1 := by
  have nonzero : ((1 : Int) : ZMod p)≠0 := by simp
  have witness := manualInverseInt_correct p 1 nonzero
  exact witness.choose_spec.1.trans (congrArg some (inverse_choice_one p nonzero))

theorem result_exact (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low : List Int) :
    (compute skip p low).values=canonicalKernel p low := by
  change multiplyIntegerLoops p (kernel low) [1]=_
  rw [multiply_one_value,normalize_kernel p (Fact.out : Nat.Prime p).one_lt]

theorem native_fast_value (p : Nat) [Fact (Nat.Prime p)] (low : List Int) :
    normalizeFieldArray p (SchoofKaratsubaSource.run (kernel low) [1])=canonicalKernel p low := by
  rw [SchoofKaratsubaSource.normalized_source_reference,multiply_one_value,
    normalize_kernel p (Fact.out : Nat.Prime p).one_lt]

theorem complete_cost (skip : Bool) (p coefficientBits : Nat) [Fact (Nat.Prime p)] (low : List Int)
    (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) :
    (compute skip p low).work ≤ budget p coefficientBits (kernel low).length := by
  have inverse := EuclidInverseWork.wrapper_cost_bound 1 p p.size (Fact.out : Nat.Prime p).pos
    (by have prime := (Fact.out : Nat.Prime p).one_lt; omega) (Nat.size_le.mp (Nat.le_refl p.size))
  have product := SchoofKaratsubaBitBudget.complete_quadratic_budget skip p (kernel low) [1] coefficientBits 1
    (fun value member => Nat.size_le.mp (bounded value member)) (by intro value member; simp only [List.mem_singleton] at member; subst value; decide)
  have shape : SchoofKaratsubaBitBudget.quadraticBudget p (kernel low) [1] coefficientBits 1=
      SchoofKaratsubaBitBudget.quadraticBudget p (List.replicate (kernel low).length 0) [1] coefficientBits 1 := by
    simp only [SchoofKaratsubaBitBudget.quadraticBudget,SchoofKaratsubaBitBudget.bits,SchoofKaratsubaBitBudget.depth,List.length_replicate]
  rw [shape] at product
  change EuclidInverseWork.wrapperCost 1 p+SchoofKaratsubaBitBudget.normalizedCost skip p (kernel low) [1]+5 ≤ _
  unfold budget
  omega

theorem source_monic_eq_normalize (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    sourceMonicGcd p left right=
      (SchoofPolynomialGcdWork.normalize skip p (normalizeFieldArray p (sourceGcdNormalized p left right))
        (normalizeFieldArray_idempotent p _)).1 := by
  unfold sourceMonicGcd SchoofPolynomialGcdWork.normalize
  dsimp only
  split <;> rfl

theorem normalize_monic_fixed (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (canonical : normalizeFieldArray p values=values) (nonempty : values≠[]) (leading : values.getLast nonempty=1) :
    (SchoofPolynomialGcdWork.normalize skip p values canonical).1=values := by
  unfold SchoofPolynomialGcdWork.normalize
  rw [dite_eq_right nonempty]
  dsimp only
  have nonzero : ((values.getLast nonempty : Int) : ZMod p)≠0 := by rw [leading]; simp
  let witness := manualInverseInt_correct p (values.getLast nonempty) nonzero
  change multiplyIntegerLoops p values [witness.choose]=values
  have found : manualInverseInt p 1=some witness.choose :=
    (congrArg (manualInverseInt p) leading).symm.trans witness.choose_spec.1
  have chosen : witness.choose=1 := Option.some.inj (found.symm.trans (manual_inverse_one p))
  rw [chosen,multiply_one_value,canonical]

theorem source_empty_exact (p : Nat) [Fact (Nat.Prime p)] (low : List Int) :
    sourceMonicGcd p (kernel low) []=canonicalKernel p low := by
  rw [source_monic_eq_normalize false,sourceGcdNormalized_empty]
  simp only [normalize_kernel p (Fact.out : Nat.Prime p).one_lt]
  have nonempty : canonicalKernel p low≠[] := by
    have length := canonical_length p low
    intro empty
    rw [empty,List.length_nil] at length
    omega
  exact normalize_monic_fixed false p _ (canonical_normalized p (Fact.out : Nat.Prime p).one_lt low)
    nonempty (by simp [canonicalKernel])

end Cryptopals.SEAKernelGcdRawFinish
