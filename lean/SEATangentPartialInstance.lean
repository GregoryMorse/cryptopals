import SEASparsePartialSemantics
import SEAFieldTangentWork
import Mathlib.Algebra.DualNumber
import Mathlib.Algebra.Module.Opposite

set_option autoImplicit false

/-! Literal scalar value/tangent bodies instantiate the sparse evaluator.
The interpretation is the dual-number ring, so the complete iterated
partial identity includes its forward derivative in positive characteristic. -/
namespace Cryptopals.SEATangentPartialInstance

open SEAStateResult
open scoped RightActions

abbrev Valid (p : Nat) := SEATangentWork.Valid (SEAFieldTangentWork.Canonical p)
def Invariant (_ : Unit) : Prop := True

def arithmetic (csharp : Bool) (p : Nat) : SEASparsePartialCore.Arithmetic (Int×Int) Unit where
  constant := fun n => lift (SEATangentWork.constant (SEAFieldTangentWork.arithmetic csharp p) n)
  add := fun a b => lift (SEATangentWork.componentwise (SEAFieldTangentWork.arithmetic csharp p).add a b)
  mul := fun a b => lift (SEATangentWork.product (SEAFieldTangentWork.arithmetic csharp p) a b)
  power := fun a n => lift (SEATangentWork.exponent (SEAFieldTangentWork.arithmetic csharp p) a n)

def constantBudget (p bits : Nat) : Nat :=
  SEAFieldScalarWork.normalizeBudget p bits+1+SEAFieldScalarWork.normalizeBudget p 0+1+2

def powerBudget (p bits : Nat) : Nat :=
  2*SEAFieldPowerWork.budget p p.size bits+SEAFieldScalarWork.normalizeBudget p bits+1+
    2*SEAFieldScalarWork.budget p p.size+7+SEATangentWork.exponentControlBudget bits

def prices (p constantBits exponentBits : Nat) : SEASparsePartialCore.Prices where
  constant := constantBudget p constantBits
  add := 2*(SEAFieldTangentWork.prices p).add+2
  mul := 3*(SEAFieldTangentWork.prices p).mul+(SEAFieldTangentWork.prices p).add+4
  power := powerBudget p exponentBits

theorem normalization_budget_mono (p small large : Nat) (within : small ≤ large) :
    SEAFieldScalarWork.normalizeBudget p small ≤ SEAFieldScalarWork.normalizeBudget p large := by
  unfold SEAFieldScalarWork.normalizeBudget
  gcongr

theorem scalar_power_budget_mono (p small large : Nat) (within : small ≤ large) :
    SEAFieldPowerWork.budget p p.size small ≤ SEAFieldPowerWork.budget p p.size large := by
  unfold SEAFieldPowerWork.budget SEAFieldPowerWork.prepareBudget SchoofBinaryPowerWork.bitBudget
  gcongr

theorem exponent_budget_bound (p bits n : Nat) (within : n.size ≤ bits) :
    SEATangentWork.exponentBudget (SEAFieldTangentWork.prices p) n ≤ powerBudget p bits := by
  have previous : (n-1).size ≤ bits := (Nat.size_le_size (Nat.sub_le _ _)).trans within
  have valueCost := scalar_power_budget_mono p n.size bits within
  have previousCost := scalar_power_budget_mono p (n-1).size bits previous
  have constantCost := normalization_budget_mono p n.size bits within
  have zeroCost := normalization_budget_mono p 0 bits (Nat.zero_le _)
  have control : SEATangentWork.exponentControlBudget n.size ≤ SEATangentWork.exponentControlBudget bits := by
    unfold SEATangentWork.exponentControlBudget
    gcongr
  have zeroBits : (0 : Int).natAbs.size=0 := rfl
  unfold SEATangentWork.exponentBudget powerBudget
  dsimp only [SEAFieldTangentWork.prices]
  simp only [Int.natAbs_natCast,zeroBits]
  split <;> omega

theorem constant_bounded (csharp : Bool) (p bits : Nat) (positive : 0 < p) (n : Int)
    (within : n.natAbs.size ≤ bits) :
    Bounded (Valid p) Invariant (constantBudget p bits) ((arithmetic csharp p).constant n) := by
  have body := SEAFieldTangentWork.constant_complete csharp p positive n
  have bound := normalization_budget_mono p n.natAbs.size bits within
  apply lift_bounded
  apply SEAWorkResult.bounded_mono _ _ _ _ body
  change SEAFieldScalarWork.normalizeBudget p n.natAbs.size+1+
    (SEAFieldScalarWork.normalizeBudget p 0+1)+2 ≤ constantBudget p bits
  unfold constantBudget
  omega

theorem power_bounded (csharp : Bool) (p bits : Nat) (positive : 0 < p)
    (a : Int×Int) (good : Valid p a) (n : Nat) (within : n.size ≤ bits) :
    Bounded (Valid p) Invariant (powerBudget p bits) ((arithmetic csharp p).power a n) :=
  lift_bounded _ _ _ (SEAWorkResult.bounded_mono _ _ _ _
    (SEAFieldTangentWork.exponent_complete csharp p positive a good n) (exponent_budget_bound p bits n within))

theorem constant_total (csharp : Bool) (p : Nat) (n : Int) :
    Total Invariant ((arithmetic csharp p).constant n) := fun _ _ => ⟨_,rfl⟩

theorem add_total (csharp : Bool) (p : Nat) (a b : Int×Int) :
    Total Invariant ((arithmetic csharp p).add a b) := fun _ _ => ⟨_,rfl⟩

theorem mul_total (csharp : Bool) (p : Nat) (a b : Int×Int) :
    Total Invariant ((arithmetic csharp p).mul a b) := fun _ _ => ⟨_,rfl⟩

theorem power_total (csharp : Bool) (p : Nat) (a : Int×Int) (n : Nat) :
    Total Invariant ((arithmetic csharp p).power a n) := by
  intro state _
  by_cases zero : n=0
  · subst n; exact ⟨_,rfl⟩
  · dsimp only [arithmetic,lift,SEATangentWork.exponent,SEAFieldTangentWork.arithmetic,
      SEAFieldTangentWork.scalar,SEAWorkResult.bind]
    simp only [zero,ite_false]
    exact ⟨_,rfl⟩

theorem safe (csharp : Bool) (p constantBits exponentBits : Nat) (positive : 0 < p) :
    SEASparsePartialCore.Safe (arithmetic csharp p) (Valid p) Invariant constantBits exponentBits
      (prices p constantBits exponentBits) where
  constant := fun n within => ⟨constant_bounded csharp p constantBits positive n within,constant_total csharp p n⟩
  add := fun a b ha hb => ⟨lift_bounded _ _ _ (SEAFieldTangentWork.add_complete csharp p positive a b ha hb),add_total csharp p a b⟩
  mul := fun a b ha hb => ⟨lift_bounded _ _ _ (SEAFieldTangentWork.product_complete csharp p positive a b ha hb),mul_total csharp p a b⟩
  power := fun a n ha within => ⟨power_bounded csharp p exponentBits positive a ha n within,power_total csharp p a n⟩

def translate {F : Type*} (value : SEAFieldJet59.Jet F) : DualNumber F := ⟨value.value,value.tangent⟩
def decode (p : Nat) (value : Int×Int) : DualNumber (ZMod p) := ⟨(value.1 : ZMod p),(value.2 : ZMod p)⟩

theorem translate_add {F : Type*} [Field F] (a b : SEAFieldJet59.Jet F) :
    translate (SEAFieldJet59.add a b)=translate a+translate b := rfl

theorem translate_mul {F : Type*} [Field F] (a b : SEAFieldJet59.Jet F) :
    translate (SEAFieldJet59.mul a b)=translate a*translate b := by
  apply TrivSqZeroExt.ext
  · rfl
  · change a.tangent*b.value+a.value*b.tangent=a.value*b.tangent+a.tangent*b.value
    exact add_comm _ _

theorem translate_power {F : Type*} [Field F] (a : SEAFieldJet59.Jet F) (n : Nat) :
    translate (⟨a.value^n,(n : F)*a.value^(n-1)*a.tangent⟩ : SEAFieldJet59.Jet F)=translate a^n := by
  apply TrivSqZeroExt.ext
  · rfl
  · change (n : F)*a.value^(n-1)*a.tangent=TrivSqZeroExt.snd ((translate a)^n)
    rw [TrivSqZeroExt.snd_pow]
    simp only [translate,TrivSqZeroExt.snd_mk,TrivSqZeroExt.fst_mk,
      Nat.pred_eq_sub_one,nsmul_eq_mul,smul_eq_mul]
    ring

theorem meaning (csharp : Bool) (p constantBits exponentBits : Nat) [Fact (Nat.Prime p)] :
    SEASparsePartialSemantics.Meaning (arithmetic csharp p) (Valid p) Invariant (decode p)
      constantBits exponentBits where
  constant := by
    intro n within
    apply ensures_strengthen _ _ _ ((safe csharp p constantBits exponentBits (Fact.out : Nat.Prime p).pos).constant n within).1.2
    intro state _ answer returned
    have body := SEATangentSemantics.constant_meaning _ _ (SEAFieldTangentWork.interprets csharp p) n answer returned
    have mapped := congrArg translate body
    exact mapped.trans (TrivSqZeroExt.inl_intCast (R := ZMod p) (M := ZMod p) n)
  add := by
    intro a b ha hb
    apply ensures_strengthen _ _ _ ((safe csharp p constantBits exponentBits (Fact.out : Nat.Prime p).pos).add a b ha hb).1.2
    intro state _ answer returned
    have mapped := congrArg translate (SEATangentSemantics.add_meaning _ _ (SEAFieldTangentWork.interprets csharp p) a b answer returned)
    exact mapped.trans (translate_add
      (SEATangentSemantics.decodeJet (fun value : Int => (value : ZMod p)) a)
      (SEATangentSemantics.decodeJet (fun value : Int => (value : ZMod p)) b))
  mul := by
    intro a b ha hb
    apply ensures_strengthen _ _ _ ((safe csharp p constantBits exponentBits (Fact.out : Nat.Prime p).pos).mul a b ha hb).1.2
    intro state _ answer returned
    have mapped := congrArg translate (SEATangentSemantics.product_meaning _ _ (SEAFieldTangentWork.interprets csharp p) a b answer returned)
    exact mapped.trans (translate_mul
      (SEATangentSemantics.decodeJet (fun value : Int => (value : ZMod p)) a)
      (SEATangentSemantics.decodeJet (fun value : Int => (value : ZMod p)) b))
  power := by
    intro a n ha within
    apply ensures_strengthen _ _ _ ((safe csharp p constantBits exponentBits (Fact.out : Nat.Prime p).pos).power a n ha within).1.2
    intro state _ answer returned
    have mapped := congrArg translate (SEATangentSemantics.exponent_meaning _ _ (SEAFieldTangentWork.interprets csharp p) a answer n returned)
    exact mapped.trans (translate_power (⟨(a.1 : ZMod p),(a.2 : ZMod p)⟩ : SEAFieldJet59.Jet (ZMod p)) n)

end Cryptopals.SEATangentPartialInstance
