import SEASparsePartialSemantics
import SEAQuotientArithmeticWork

set_option autoImplicit false

/-! Actual quotient operations instantiate the stateful sparse evaluator.
All four operations are total. Decode is the entire quotient ring, not
evaluation at its field-valued roots, so nilpotents are preserved. -/
namespace Cryptopals.SEAQuotientPartialInstance

open Polynomial SchoofModularProductWork SchoofSignedProductWork SchoofCanonicalCoefficients
open SchoofIntBridge SchoofFixedCanonicalArrays
open SEAStateResult

abbrev Valid := SEAQuotientArithmeticWork.ValueSafe
abbrev Invariant := SEAQuotientArithmeticWork.CacheSafe

noncomputable def arithmetic (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :
    SEASparsePartialCore.Arithmetic (List Int) Cache where
  constant := fun value state => SEAQuotientArithmeticWork.promote (SEAQuotientConstantWork.step csharp p initial value state)
  add := fun left right state => SEAQuotientArithmeticWork.promote (SEAQuotientSumWork.add csharp p initial left right state)
  mul := fun left right state => SEAQuotientArithmeticWork.promote (SEAQuotientProductWork.step csharp p initial left right state)
  power := fun value exponent state =>
    let result := SEAQuotientPowerWork.power csharp p initial exponent value state
    ⟨some result.value,result.state,SEAQuotientPowerWork.cost csharp p initial exponent value state⟩

def prices (csharp : Bool) (height degree constantBits exponentBits : Nat) : SEASparsePartialCore.Prices where
  constant := SEAQuotientConstantWork.budget csharp height constantBits degree degree
  add := SEAQuotientSumWork.addBudget csharp height degree degree
  mul := SEAQuotientProductWork.budget csharp height degree degree
  power := SEAQuotientPowerWork.budget csharp height degree degree exponentBits

theorem empty_valid (p degree : Nat) : Valid p degree [] := ⟨rfl,Nat.zero_le _⟩

theorem constant_bounded (csharp : Bool) (p height bits : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (value : Int) (bounded : value.natAbs.size ≤ bits) :
    Bounded (Valid p initial.length) (Invariant p initial)
      (prices csharp height initial.length bits 0).constant ((arithmetic csharp p initial).constant value) := by
  refine ⟨?_,?_⟩
  · intro state hs
    exact SEAQuotientConstantWork.complete_cost csharp p height bits initial.length within initial value state
      canonical (Nat.le_refl _) positive bounded hs.1
  · intro state hs
    have result := SEAQuotientArithmeticWork.whole_operation_closed csharp p height within initial canonical positive
      (.constant value) [] [] (empty_valid p _) (empty_valid p _) state hs
    exact ⟨result.2.1,result.1⟩

theorem add_bounded (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (left right : List Int) (hl : Valid p initial.length left) (hr : Valid p initial.length right) :
    Bounded (Valid p initial.length) (Invariant p initial)
      (prices csharp height initial.length 0 0).add ((arithmetic csharp p initial).add left right) := by
  constructor
  · intro state hs
    exact (SEAQuotientArithmeticWork.whole_operation_closed csharp p height within initial canonical positive
      .add left right hl hr state hs).2.2
  · intro state hs
    have result := SEAQuotientArithmeticWork.whole_operation_closed csharp p height within initial canonical positive
      .add left right hl hr state hs
    exact ⟨result.2.1,result.1⟩

theorem mul_bounded (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (left right : List Int) (hl : Valid p initial.length left) (hr : Valid p initial.length right) :
    Bounded (Valid p initial.length) (Invariant p initial)
      (prices csharp height initial.length 0 0).mul ((arithmetic csharp p initial).mul left right) := by
  constructor
  · intro state hs
    exact (SEAQuotientArithmeticWork.whole_operation_closed csharp p height within initial canonical positive
      .mul left right hl hr state hs).2.2
  · intro state hs
    have result := SEAQuotientArithmeticWork.whole_operation_closed csharp p height within initial canonical positive
      .mul left right hl hr state hs
    exact ⟨result.2.1,result.1⟩

theorem power_bounded (csharp : Bool) (p height bits : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (value : List Int) (good : Valid p initial.length value) (exponent : Nat) (bounded : exponent.size ≤ bits) :
    Bounded (Valid p initial.length) (Invariant p initial)
      (prices csharp height initial.length 0 bits).power ((arithmetic csharp p initial).power value exponent) := by
  constructor
  · intro state hs
    exact SEAQuotientPowerWork.complete_cost csharp p height initial.length bits within initial canonical (Nat.le_refl _)
      positive exponent bounded value state (SEAQuotientArithmeticWork.original_bounds p height _ within value good) hs.1
  · intro state hs
    have result := SEAQuotientArithmeticWork.whole_operation_closed csharp p height within initial canonical positive
      (.power exponent) value [] good (empty_valid p _) state hs
    exact ⟨result.2.1,result.1⟩

theorem safe (csharp : Bool) (p height constantBits exponentBits : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length) :
    SEASparsePartialCore.Safe (arithmetic csharp p initial) (Valid p initial.length) (Invariant p initial)
      constantBits exponentBits (prices csharp height initial.length constantBits exponentBits) where
  constant := fun value bounded => ⟨constant_bounded csharp p height constantBits within initial canonical positive value bounded,
    fun _ _ => ⟨_,rfl⟩⟩
  add := fun left right hl hr => ⟨add_bounded csharp p height within initial canonical positive left right hl hr,
    fun _ _ => ⟨_,rfl⟩⟩
  mul := fun left right hl hr => ⟨mul_bounded csharp p height within initial canonical positive left right hl hr,
    fun _ _ => ⟨_,rfl⟩⟩
  power := fun value exponent good bounded => ⟨power_bounded csharp p height exponentBits within initial canonical positive value good exponent bounded,
    fun _ _ => ⟨_,rfl⟩⟩

noncomputable def decode (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (value : List Int) :
    AdjoinRoot (denote p (initial++[1])) := SchoofCachedPowerWork.residue p initial value

theorem project_remainder {K : Type*} [Field K] (modulus input : Polynomial K) :
    AdjoinRoot.mk modulus (input % modulus)=AdjoinRoot.mk modulus input := by
  have mapped := congrArg (AdjoinRoot.mk modulus) (EuclideanDomain.mod_add_div input modulus)
  simpa only [map_add,map_mul,AdjoinRoot.mk_self,zero_mul,add_zero] using mapped

theorem meaning (csharp : Bool) (p height constantBits exponentBits : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length) :
    SEASparsePartialSemantics.Meaning (arithmetic csharp p initial) (Valid p initial.length) (Invariant p initial)
      (decode p initial) constantBits exponentBits where
  constant := by
    intro value bounded
    apply ensures_strengthen _ _ _ ((safe csharp p height constantBits exponentBits within initial canonical positive).constant value bounded).1.2
    intro state hs answer returned
    have equal := Option.some.inj returned
    rw [← equal]
    change AdjoinRoot.mk _ (denote p (SEAQuotientConstantWork.step csharp p initial value state).value)=(value : AdjoinRoot _)
    rw [SEAQuotientConstantWork.value_constant csharp p initial value state positive canonical hs.2]
    exact map_intCast (AdjoinRoot.mk _) value
  add := by
    intro left right hl hr
    apply ensures_strengthen _ _ _ ((safe csharp p height constantBits exponentBits within initial canonical positive).add left right hl hr).1.2
    intro state hs answer returned
    have equal := Option.some.inj returned
    rw [← equal]
    change AdjoinRoot.mk _ (denote p (SEAQuotientSumWork.add csharp p initial left right state).value)=_+_
    rw [SEAQuotientSumWork.add_polynomial csharp p initial left right state canonical hs.2,project_remainder,map_add]
    rfl
  mul := by
    intro left right hl hr
    apply ensures_strengthen _ _ _ ((safe csharp p height constantBits exponentBits within initial canonical positive).mul left right hl hr).1.2
    intro state hs answer returned
    have equal := Option.some.inj returned
    rw [← equal]
    change AdjoinRoot.mk _ (denote p (SEAQuotientProductWork.step csharp p initial left right state).value)=_*_
    rw [SEAQuotientProductWork.value_polynomial csharp p initial left right state canonical hs.2,project_remainder,map_mul]
    rfl
  power := by
    intro value exponent good bounded
    apply ensures_strengthen _ _ _ ((safe csharp p height constantBits exponentBits within initial canonical positive).power value exponent good bounded).1.2
    intro state hs answer returned
    have equal := Option.some.inj returned
    rw [← equal]
    exact SEAQuotientPowerWork.residue_power csharp p initial exponent value state canonical hs.2

end Cryptopals.SEAQuotientPartialInstance
