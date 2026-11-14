import CurveBezoutInputPrices
import SchoofFreshDivisionWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete fresh division-polynomial prices. The bounds consume the
existing memo/degree suppliers, include raw input normalization, guards,
cache work and tagged assembly, and cover either host's rejecting prefix.
No generated array or successful division is an input to the price. -/
namespace Cryptopals.CurveDivisionInputPrices

theorem normalize_mono (input bits width inputCap bitsCap widthCap : Nat)
    (raw : input ≤ inputCap) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofDivisionPrimitiveWork.normalizeBudget input bits width ≤
      SchoofDivisionPrimitiveWork.normalizeBudget inputCap bitsCap widthCap := by
  unfold SchoofDivisionPrimitiveWork.normalizeBudget
  gcongr

theorem multiply_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofDivisionPrimitiveWork.multiplyBudget bits width ≤ SchoofDivisionPrimitiveWork.multiplyBudget bitsCap widthCap := by
  have product := CurveResiduePolynomialPrices.multiplication_mono bits width bitsCap widthCap height length
  unfold SchoofDivisionPrimitiveWork.multiplyBudget
  omega

theorem difference_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofDivisionPrimitiveWork.differenceBudget bits width ≤ SchoofDivisionPrimitiveWork.differenceBudget bitsCap widthCap := by
  have summed := CurveBezoutInputPrices.add_mono bits width bitsCap widthCap height length
  unfold SchoofDivisionPrimitiveWork.differenceBudget SchoofPolynomialArithmeticWork.negBudget
  gcongr

theorem base_mono (bits cap : Nat) (height : bits ≤ cap) :
    SchoofDivisionBaseWork.budget bits ≤ SchoofDivisionBaseWork.budget cap := by
  have raw : SchoofDivisionBaseExpressions.bits bits ≤ SchoofDivisionBaseExpressions.bits cap := by
    unfold SchoofDivisionBaseExpressions.bits
    omega
  have three := normalize_mono _ bits 5 _ cap 5 raw height (Nat.le_refl _)
  have four := normalize_mono _ bits 7 _ cap 7 raw height (Nat.le_refl _)
  have product := multiply_mono bits 7 cap 7 height (Nat.le_refl _)
  unfold SchoofDivisionBaseWork.budget
  gcongr

theorem tagged_mono (bits factor width bitsCap factorCap widthCap : Nat)
    (height : bits ≤ bitsCap) (f : factor ≤ factorCap) (length : width ≤ widthCap) :
    SchoofDivisionTaggedWork.budget bits factor width ≤ SchoofDivisionTaggedWork.budget bitsCap factorCap widthCap := by
  have product := multiply_mono bits width bitsCap widthCap height length
  have normalized := normalize_mono bits bits factor bitsCap bitsCap factorCap height height f
  unfold SchoofDivisionTaggedWork.budget
  omega

theorem odd_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofDivisionOddWork.budget bits width ≤ SchoofDivisionOddWork.budget bitsCap widthCap := by
  have expanded : SchoofDivisionOddWork.width width ≤ SchoofDivisionOddWork.width widthCap := by
    unfold SchoofDivisionOddWork.width
    omega
  have product := tagged_mono bits 4 _ bitsCap 4 _ height (Nat.le_refl _) expanded
  have difference := difference_mono bits _ bitsCap _ height expanded
  unfold SchoofDivisionOddWork.budget
  omega

theorem even_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofDivisionEvenWork.budget bits width ≤ SchoofDivisionEvenWork.budget bitsCap widthCap := by
  have expanded : SchoofDivisionEvenWork.width width ≤ SchoofDivisionEvenWork.width widthCap := by
    unfold SchoofDivisionEvenWork.width
    omega
  have product := tagged_mono bits 4 _ bitsCap 4 _ height (Nat.le_refl _) expanded
  have difference := difference_mono bits _ bitsCap _ height expanded
  unfold SchoofDivisionEvenWork.budget
  omega

theorem inverse_mono (bits cap : Nat) (height : bits ≤ cap) :
    SchoofModulusConstructionWork.inverseBudget bits ≤ SchoofModulusConstructionWork.inverseBudget cap := by
  have inverse := CurveResiduePolynomialPrices.inverse_mono bits cap height
  unfold SchoofModulusConstructionWork.inverseBudget
  gcongr

theorem fixed_division_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofDivisionWrapperWork.budget bits bits width 3 ≤ SchoofDivisionWrapperWork.budget bitsCap bitsCap widthCap 3 := by
  have row := CurveResiduePolynomialPrices.per_row_mono bits 3 bitsCap 3 height (Nat.le_refl _)
  have inverse := CurveResiduePolynomialPrices.inverse_mono bits bitsCap height
  unfold SchoofDivisionWrapperWork.budget
  gcongr

theorem even_finish_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofDivisionEvenFinishWork.budget bits width ≤ SchoofDivisionEvenFinishWork.budget bitsCap widthCap := by
  have normalized := normalize_mono bits bits 4 bitsCap bitsCap 4 height height (Nat.le_refl _)
  have divided := fixed_division_mono bits width bitsCap widthCap height length
  have inverted := inverse_mono bits bitsCap height
  have multiplied := multiply_mono bits width bitsCap widthCap height length
  unfold SchoofDivisionEvenFinishWork.budget
  omega

theorem even_full_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofDivisionEvenFinishWork.fullBudget bits width ≤ SchoofDivisionEvenFinishWork.fullBudget bitsCap widthCap := by
  have expanded : SchoofDivisionEvenWork.width width ≤ SchoofDivisionEvenWork.width widthCap := by
    unfold SchoofDivisionEvenWork.width
    omega
  have body := even_mono bits width bitsCap widthCap height length
  have finish := even_finish_mono bits _ bitsCap _ height expanded
  unfold SchoofDivisionEvenFinishWork.fullBudget
  omega

theorem index_mono (bits cap : Nat) (height : bits ≤ cap) :
    SchoofDivisionIndexWork.budget bits ≤ SchoofDivisionIndexWork.budget cap := by
  unfold SchoofDivisionIndexWork.budget
  gcongr

theorem assembly_mono (bits keys limit bitsCap keyCap limitCap : Nat)
    (height : bits ≤ bitsCap) (indices : keys ≤ keyCap) (level : limit ≤ limitCap) :
    SchoofDivisionMemoAssemblyWork.taggedBudget bits keys limit ≤ SchoofDivisionMemoAssemblyWork.taggedBudget bitsCap keyCap limitCap := by
  have maximum := max_le_max level (Nat.le_refl 4)
  have width : SchoofDivisionMemoAssemblyWork.width limit ≤ SchoofDivisionMemoAssemblyWork.width limitCap := by
    unfold SchoofDivisionMemoAssemblyWork.width
    gcongr
  have base := base_mono bits bitsCap height
  have odd := odd_mono bits _ bitsCap _ height width
  have even := even_full_mono bits _ bitsCap _ height width
  have index := index_mono keys keyCap indices
  unfold SchoofDivisionMemoAssemblyWork.taggedBudget
  gcongr

theorem memo_mono (host : Bool) (initial n keys unit initialCap limit keyCap unitCap : Nat)
    (cache : initial ≤ initialCap) (level : n ≤ limit) (indices : keys ≤ keyCap) (work : unit ≤ unitCap) :
    SchoofWeightedMemoBounds.budget host initial n keys unit ≤ SchoofWeightedMemoBounds.budget host initialCap limit keyCap unitCap := by
  have sizes := Nat.size_le_size level
  have probe : SchoofMemoLookupWork.probeBudget keys ≤ SchoofMemoLookupWork.probeBudget keyCap := by
    unfold SchoofMemoLookupWork.probeBudget
    gcongr
  unfold SchoofWeightedMemoBounds.budget
  gcongr

theorem entry_mono (bits keys limit initial n bitsCap keyCap limitCap initialCap nCap : Nat)
    (height : bits ≤ bitsCap) (indices : keys ≤ keyCap) (level : limit ≤ limitCap)
    (cache : initial ≤ initialCap) (selected : n ≤ nCap) :
    SchoofDivisionWeightedEntryCore.taggedBudget bits keys limit initial n ≤
      SchoofDivisionWeightedEntryCore.taggedBudget bitsCap keyCap limitCap initialCap nCap := by
  have assembly := assembly_mono bits keys limit bitsCap keyCap limitCap height indices level
  have memo := memo_mono false initial n keys _ initialCap nCap keyCap _ cache selected indices assembly
  unfold SchoofDivisionWeightedEntryCore.taggedBudget
  omega

theorem keys_mono (n cap : Nat) (level : n ≤ cap) :
    SchoofDivisionWeightedMemo.keyBits n ≤ SchoofDivisionWeightedMemo.keyBits cap := by
  exact Nat.size_le_size (max_le_max level (Nat.le_refl 4))

theorem input_mono (bits input bitsCap inputCap : Nat) (height : bits ≤ bitsCap) (raw : input ≤ inputCap) :
    SchoofDivisionWeightedPublicTagged.inputBudget bits input ≤ SchoofDivisionWeightedPublicTagged.inputBudget bitsCap inputCap := by
  unfold SchoofDivisionWeightedPublicTagged.inputBudget
  gcongr

theorem guard_mono (bits keys bitsCap keyCap : Nat) (height : bits ≤ bitsCap) (indices : keys ≤ keyCap) :
    SchoofDivisionPublicGuard.budget bits keys ≤ SchoofDivisionPublicGuard.budget bitsCap keyCap := by
  unfold SchoofDivisionPublicGuard.budget
  gcongr

def freshPrice (height input level : Nat) : Nat :=
  SchoofDivisionWeightedPublicTagged.pythonBudget height input (level : Int)

theorem fresh_bound (csharp : Bool) (bits input ell bitsCap inputCap level : Nat)
    (height : bits ≤ bitsCap) (raw : input ≤ inputCap) (selected : ell ≤ level) :
    SchoofFreshDivisionWork.budget csharp bits input ell ≤ freshPrice bitsCap inputCap level := by
  have keys := keys_mono ell level selected
  have core := entry_mono bits _ ell 0 ell bitsCap _ level 0 level height keys selected (Nat.le_refl _) selected
  have inputs := input_mono bits input bitsCap inputCap height raw
  have normalized := normalize_mono bits bits 4 bitsCap bitsCap 4 height height (Nat.le_refl _)
  have inverted := inverse_mono bits bitsCap height
  have guards := guard_mono bits ell.size bitsCap level.size height (Nat.size_le_size selected)
  cases csharp <;>
    simp only [SchoofFreshDivisionWork.budget, Bool.false_eq_true, ite_false, ite_true,
      freshPrice, SchoofDivisionWeightedPublicTagged.pythonBudget,
      SchoofDivisionWeightedPublicTagged.pythonAcceptedBudget, SchoofDivisionWeightedPublicTagged.csharpBudget,
      Int.toNat_natCast, Int.natAbs_natCast] <;> omega

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : Int) (ell level : Nat) (selected : ell ≤ level) :
    SchoofWeightedMemoBounds.total (SchoofFreshDivisionWork.compute csharp p a b ell) ≤
      freshPrice p.size (SEAElkiesKernelPriceInputs.parameterHeight p a b) level := by
  have parameters : a.natAbs.size ≤ SEAElkiesKernelPriceInputs.parameterHeight p a b ∧
      b.natAbs.size ≤ SEAElkiesKernelPriceInputs.parameterHeight p a b := by
    unfold SEAElkiesKernelPriceInputs.parameterHeight
    omega
  exact (SchoofFreshDivisionWork.complete_cost csharp p p.size _ large
    (Nat.size_le.mp (Nat.le_refl p.size)) a b ell parameters.1 parameters.2).trans
    (fresh_bound csharp p.size _ ell p.size _ level (Nat.le_refl _) (Nat.le_refl _) selected)

end Cryptopals.CurveDivisionInputPrices
