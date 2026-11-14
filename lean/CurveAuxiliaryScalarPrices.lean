import SEAUniformCrtPreparation
import SEAUniformFinishPrices

set_option autoImplicit false
set_option Elab.async false

/-! Monotonicity of the actual SEA scalar/CRT/finish price envelopes.
Public matching limits, field and root stay fixed; only generated count,
auxiliary maximum and operand widths are enlarged. -/
namespace Cryptopals.CurveAuxiliaryScalarPrices

open SEAUniformScalarPrices

theorem normalize_mono (a b A B : Nat) (ha : a ≤ A) (hb : b ≤ B) : normalizePrice a b ≤ normalizePrice A B := by
  unfold normalizePrice
  gcongr

theorem inverse_mono (a b A B : Nat) (ha : a ≤ A) (hb : b ≤ B) : inversePrice a b ≤ inversePrice A B := by
  unfold inversePrice normalizePrice EuclidInverseWork.budget EuclidInverseWork.roundBudget
  gcongr

theorem step_mono (a b A B : Nat) (ha : a ≤ A) (hb : b ≤ B) : crtStepPrice a b ≤ crtStepPrice A B := by
  have inverse := inverse_mono a b A B ha hb
  unfold crtStepPrice SEACrtStepWork.arithmeticBudget
  gcongr

theorem signed_single_mono (a b A B : Nat) (ha : a ≤ A) (hb : b ≤ B) : signedSinglePrice a b ≤ signedSinglePrice A B := by
  have inverse := inverse_mono a (2*b) A (2*B) ha (Nat.mul_le_mul_left _ hb)
  unfold signedSinglePrice SEACrtStepWork.arithmeticBudget SEACrtSignedWork.finishBudget
  gcongr

theorem signed_mono (a b c A B C : Nat) (ha : a ≤ A) (hb : b ≤ B) (hc : c ≤ C) : signedPrice a b c ≤ signedPrice A B C := by
  have single := signed_single_mono a b A B ha hb
  unfold signedPrice
  gcongr

theorem width_mono (n m N M : Nat) (hn : n ≤ N) (hm : m ≤ M) :
    SEAUniformCrtPreparation.width n m ≤ SEAUniformCrtPreparation.width N M := by
  have bits := Nat.size_le_size hm
  unfold SEAUniformCrtPreparation.width
  gcongr

theorem ordering_mono (n m N M : Nat) (hn : n ≤ N) (hm : m ≤ M) :
    SEAUniformCrtPreparation.orderingPrice n m ≤ SEAUniformCrtPreparation.orderingPrice N M := by
  have countBits := Nat.size_le_size hn
  have maximumBits := Nat.size_le_size hm
  unfold SEAUniformCrtPreparation.orderingPrice SEACrtOrderingWork.rowsBudget SEACrtOrderingWork.insertBudget
    SEACrtOrderingWork.unitBudget SEACrtOrderingWork.administration
  gcongr

theorem partition_mono (n m N M : Nat) (hn : n ≤ N) (hm : m ≤ M) :
    SEAUniformCrtPreparation.partitionPrice n m ≤ SEAUniformCrtPreparation.partitionPrice N M := by
  have room := width_mono n m N M hn hm
  have countBits := Nat.size_le_size hn
  unfold SEAUniformCrtPreparation.partitionPrice SEACrtPartitionWork.stepBudget SEACrtOrderingWork.administration
  gcongr

theorem combination_unit_mono (m b M B limit : Nat) (hm : m ≤ M) (hb : b ≤ B) :
    SEAUniformCrtPreparation.combinationUnit m b limit ≤ SEAUniformCrtPreparation.combinationUnit M B limit := by
  have maximumBits := Nat.size_le_size hm
  have bits : b+2*m.size+2 ≤ B+2*M.size+2 := by omega
  have inverse := inverse_mono m.size (b+2*m.size+2) M.size (B+2*M.size+2) maximumBits bits
  unfold SEAUniformCrtPreparation.combinationUnit SEACrtCombinationWork.rowsBudget SEACrtCombinationWork.rowBudget
    SEACrtStepWork.arithmeticBudget
  dsimp only
  gcongr

theorem combination_mono (n m N M limit : Nat) (hn : n ≤ N) (hm : m ≤ M) :
    SEAUniformCrtPreparation.combinationPrice n m limit ≤ SEAUniformCrtPreparation.combinationPrice N M limit := by
  have unit := combination_unit_mono m (SEAUniformCrtPreparation.width n m) M (SEAUniformCrtPreparation.width N M) limit
    hm (width_mono n m N M hn hm)
  unfold SEAUniformCrtPreparation.combinationPrice
  gcongr

theorem core_mono (n m t b N M T B limit : Nat) (hn : n ≤ N) (hm : m ≤ M) (ht : t ≤ T) (hb : b ≤ B) :
    SEAUniformCrtPreparation.corePrice n m t b limit ≤ SEAUniformCrtPreparation.corePrice N M T B limit := by
  have room := width_mono n m N M hn hm
  have combination := combination_mono n m N M limit hn hm
  have signed := signed_mono (SEAUniformCrtPreparation.width n m) (t+b+2*SEAUniformCrtPreparation.width n m+2) limit
    (SEAUniformCrtPreparation.width N M) (T+B+2*SEAUniformCrtPreparation.width N M+2) limit room (by omega) (Nat.le_refl _)
  unfold SEAUniformCrtPreparation.corePrice
  omega

theorem preparation_mono (n m t b N M T B limit : Nat) (hn : n ≤ N) (hm : m ≤ M) (ht : t ≤ T) (hb : b ≤ B) :
    SEAUniformCrtPreparation.price n m t b limit ≤ SEAUniformCrtPreparation.price N M T B limit := by
  have ordered := ordering_mono n m N M hn hm
  have partition := partition_mono n m N M hn hm
  have core := core_mono n m t b N M T B limit hn hm ht hb
  have room := width_mono n m N M hn hm
  have precheck : SEAUniformCrtPreparation.precheckPrice (SEAUniformCrtPreparation.width n m) limit ≤ 
      SEAUniformCrtPreparation.precheckPrice (SEAUniformCrtPreparation.width N M) limit := by
    unfold SEAUniformCrtPreparation.precheckPrice
    gcongr
  unfold SEAUniformCrtPreparation.price
  omega

theorem restriction_row_mono (m b M B : Nat) (hm : m ≤ M) (hb : b ≤ B) :
    SEAUniformFinishPrices.rowPrice m b ≤ SEAUniformFinishPrices.rowPrice M B := by
  have maximumBits := Nat.size_le_size hm
  have normalized := normalize_mono m.size b M.size B maximumBits hb
  unfold SEAUniformFinishPrices.rowPrice SEAIntegerSetWork.memberBudget
  gcongr

theorem restriction_mono (n m b N M B : Nat) (hn : n ≤ N) (hm : m ≤ M) (hb : b ≤ B) :
    SEAUniformFinishPrices.restrictionPrice n m b ≤ SEAUniformFinishPrices.restrictionPrice N M B := by
  have row := restriction_row_mono m b M B hm hb
  unfold SEAUniformFinishPrices.restrictionPrice
  gcongr

theorem product_mono (n m b N M B : Nat) (hn : n ≤ N) (hm : m ≤ M) (hb : b ≤ B) :
    SEAUniformFinishPrices.productPrice n m b ≤ SEAUniformFinishPrices.productPrice N M B := by
  have maximumBits := Nat.size_le_size hm
  unfold SEAUniformFinishPrices.productPrice SEARestrictionProductWork.rowsBudget
  gcongr

theorem finish_mono (p root n m b N M B : Nat) (hn : n ≤ N) (hm : m ≤ M) (hb : b ≤ B) :
    SEAUniformFinishPrices.finishPrice p root n m b ≤ SEAUniformFinishPrices.finishPrice p root N M B := by
  have restriction := restriction_mono n m b N M B hn hm hb
  have product := product_mono n m 1 N M 1 hn hm (Nat.le_refl _)
  unfold SEAUniformFinishPrices.finishPrice SEAUniformFinishPrices.guardPrice SEAUniformFinishPrices.orderPrice
  gcongr

end Cryptopals.CurveAuxiliaryScalarPrices
