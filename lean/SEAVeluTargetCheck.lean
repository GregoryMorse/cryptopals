import SEAVeluValidationWork
import SEAVeluTargetNormalize
import SEACoefficientCompareWork

set_option autoImplicit false
set_option Elab.async false

/-! The complete separate parent Vélu equality check. A helper rejection
stops before proposed-coordinate normalization. Otherwise all three
normalizations precede the short-circuit comparison. -/
namespace Cryptopals.SEAVeluTargetCheck

open SEAWorkResult SEAVeluTargetNormalize SEAVeluIntegerTargetBridge

def compare (csharp : Bool) (p : Nat) (actual proposed : Triple) : Result Bool :=
  let compared := SEACoefficientCompareWork.compare (coefficients actual) (coefficients (value csharp p proposed))
  ⟨some compared.equal,work csharp p proposed+compared.work+3⟩

def comparisonBudget (p targetBits : Nat) : Nat :=
  SEAVeluTargetNormalize.budget p targetBits+SEACoefficientCompareWork.budget 3 p.size+3

def compute (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) (proposed : Triple) : Result Bool :=
  bind (SEAVeluValidationWork.compute csharp p a b kernel) (fun actual => compare csharp p actual proposed)

def budget (p parameterBits coefficientBits targetBits length : Nat) : Nat :=
  SEAVeluValidationWork.budget p parameterBits coefficientBits length+comparisonBudget p targetBits+1

attribute [local irreducible] SEAVeluValidationWork.compute

theorem comparison_true_iff (csharp : Bool) (p : Nat) (actual proposed : Triple) :
    (compare csharp p actual proposed).value=some true ↔ actual=value csharp p proposed := by
  change some (SEACoefficientCompareWork.compare (coefficients actual) (coefficients (value csharp p proposed))).equal=some true ↔ _
  rw [Option.some.injEq,SEACoefficientCompareWork.equal_iff,coefficients_injective]

theorem complete_comparison_cost (csharp : Bool) (p targetBits : Nat) (positive : 0<p)
    (actual proposed : Triple) (canonical : SEAVeluPreparedWork.Canonical p actual) (within : Within targetBits proposed) :
    (compare csharp p actual proposed).work ≤ comparisonBudget p targetBits := by
  have normalized := SEAVeluTargetNormalize.complete_cost csharp p targetBits positive proposed within
  have comparison := SEACoefficientCompareWork.width_cost (coefficients actual) (coefficients (value csharp p proposed)) 3 p.size
    (within_coefficients p.size actual (canonical_within p actual canonical))
    (within_coefficients p.size _ (canonical_within p _ (normalized_canonical csharp p positive proposed))) (by rfl)
  change work csharp p proposed+(SEACoefficientCompareWork.compare (coefficients actual) (coefficients (value csharp p proposed))).work+3 ≤ _
  unfold comparisonBudget
  omega

theorem comparison_host_agreement (p : Nat) (positive : 0<p) (actual proposed : Triple) :
    (compare false p actual proposed).value=(compare true p actual proposed).value := by
  simp only [compare,SEAVeluTargetNormalize.host_agreement p positive]

theorem complete_bounded (csharp : Bool) (p parameterBits coefficientBits targetBits : Nat)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (kernel : List Int) (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits)
    (proposed : Triple) (within : Within targetBits proposed) :
    Bounded (fun _ => True) (budget p parameterBits coefficientBits targetBits kernel.length) (compute csharp p a b kernel proposed) := by
  have helper := SEAVeluValidationWork.complete_bounded csharp p parameterBits coefficientBits a b ha hb kernel bounded
  unfold compute budget
  apply bind_bounded (fun actual => SEAVeluPreparedWork.Canonical p actual ∧ SEAVeluValidationWork.Accepted p kernel)
  · exact ⟨helper.1,fun actual returned => ⟨helper.2 actual returned,SEAVeluValidationWork.returned_header csharp p a b kernel actual returned⟩⟩
  · intro actual valid
    exact ⟨complete_comparison_cost csharp p targetBits (by have field := valid.2.1; omega) actual proposed valid.1 within,
      fun _ _ => True.intro⟩

theorem accepted_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (kernel : List Int) (proposed : Triple) :
    (compute csharp p a b kernel proposed).value=some true ↔
      SEAVeluValidationWork.Accepted p kernel ∧ integerTarget p a b kernel=value csharp p proposed := by
  constructor
  · intro returned
    obtain ⟨actual,helper,comparison⟩ := returned_bind (SEAVeluValidationWork.compute csharp p a b kernel)
      (fun actual => compare csharp p actual proposed) true returned
    have accepted := SEAVeluValidationWork.returned_header csharp p a b kernel actual helper
    have target := SEAVeluValidationWork.returned_integer_target csharp p a b kernel actual helper
    exact ⟨accepted,target.symm.trans ((comparison_true_iff csharp p actual proposed).mp comparison)⟩
  · rintro ⟨accepted,same⟩
    have helper := SEAVeluValidationWork.complete_value csharp p a b kernel
    rw [ite_eq_left accepted] at helper
    rw [compute,bind_success _ _ _ helper]
    exact (comparison_true_iff csharp p _ proposed).mpr same

theorem rejected_prefix (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) (proposed : Triple)
    (rejected : ¬ SEAVeluValidationWork.Accepted p kernel) :
    compute csharp p a b kernel proposed=⟨none,(SEAVeluHeaderWork.compute csharp p kernel).work+2⟩ := by
  unfold compute
  rw [SEAVeluValidationWork.rejected_prefix csharp p a b kernel rejected]
  rfl

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (kernel : List Int) (proposed : Triple) :
    (compute false p a b kernel proposed).value=(compute true p a b kernel proposed).value := by
  by_cases accepted : SEAVeluValidationWork.Accepted p kernel
  · have left := SEAVeluValidationWork.complete_value false p a b kernel
    have right := SEAVeluValidationWork.complete_value true p a b kernel
    rw [ite_eq_left accepted] at left right
    rw [compute,bind_success _ _ _ left,compute,bind_success _ _ _ right]
    exact comparison_host_agreement p (Fact.out : Nat.Prime p).pos _ proposed
  · rw [rejected_prefix false p a b kernel proposed accepted,rejected_prefix true p a b kernel proposed accepted]

theorem accepted_field_target (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (kernel : List Int) (proposed : Triple) (accepted : (compute csharp p a b kernel proposed).value=some true) :
    SEAVeluSourceArrayHead.sourceArrayTarget (a : ZMod p) (b : ZMod p) (SchoofIntBridge.castCoefficients p kernel)=castTarget p proposed := by
  have same := (accepted_iff csharp p a b kernel proposed).mp accepted
  rw [← integer_target_cast p a b kernel,same.2]
  exact field_value csharp p (Fact.out : Nat.Prime p).pos proposed

end Cryptopals.SEAVeluTargetCheck
