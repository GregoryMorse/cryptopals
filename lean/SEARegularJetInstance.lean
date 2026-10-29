import SEARegularScalarInstance
import SEATangentPartialWork

set_option autoImplicit false

/-! The regular Fourth program uses the literal scalar jets, including
both attempted divisions of a quotient and each repeated partial. Its
interpretation is in dual numbers over the original prime field. -/
namespace Cryptopals.SEARegularJetInstance

open SEAStateResult SEAProgramWork
open scoped RightActions

abbrev Valid := SEATangentPartialInstance.Valid
abbrev Jet (p : Nat) := {value : Int×Int // Valid p value}
abbrev State := SEARegularScalarInstance.State
def invariant (_ : Unit) : Prop := True

def pair {p : Nat} (value tangent : SEARegularScalarInstance.Scalar p) : Jet p :=
  ⟨(value.val,tangent.val),value.property,tangent.property⟩
def value {p : Nat} (jet : Jet p) : SEARegularScalarInstance.Scalar p := ⟨jet.val.1,jet.property.1⟩
def tangent {p : Nat} (jet : Jet p) : SEARegularScalarInstance.Scalar p := ⟨jet.val.2,jet.property.2⟩

def raw (csharp : Bool) (p : Nat) (input : List (List Int)) : SEAProgramDomain.Arithmetic (Int×Int) Unit (Valid p) where
  constant := fun n => lift (SEATangentWork.constant (SEAFieldTangentWork.arithmetic csharp p) n)
  unary := fun operation a => match operation with
    | .neg => lift (SEATangentWork.negative (SEAFieldTangentWork.arithmetic csharp p) a.val)
    | .power n => lift (SEATangentWork.exponent (SEAFieldTangentWork.arithmetic csharp p) a.val n)
    | .inverse | .guard => lift ⟨none,0⟩
  binary := fun operation a b => match operation with
    | .add => lift (SEATangentWork.componentwise (SEAFieldTangentWork.arithmetic csharp p).add a.val b.val)
    | .sub => lift (SEATangentWork.componentwise (SEAFieldTangentWork.arithmetic csharp p).sub a.val b.val)
    | .mul => lift (SEATangentWork.product (SEAFieldTangentWork.arithmetic csharp p) a.val b.val)
    | .div => lift (SEATangentWork.quotient (SEAFieldTangentWork.arithmetic csharp p) a.val b.val)
    | .partialDerivative dx dy => SEATangentPartialWork.compute csharp p a.val b.val dx dy input

def prices (p bits rows columns : Nat) : Prices where
  constant := fun n => (SEAFieldTangentWork.prices p).constant n+(SEAFieldTangentWork.prices p).constant 0+2
  unary := fun operation => match operation with
    | .neg => 2*(SEAFieldTangentWork.prices p).neg+2
    | .power n => SEATangentWork.exponentBudget (SEAFieldTangentWork.prices p) n
    | .inverse | .guard => 0
  binary := fun operation => match operation with
    | .add => 2*(SEAFieldTangentWork.prices p).add+2
    | .sub => 2*(SEAFieldTangentWork.prices p).sub+2
    | .mul => 3*(SEAFieldTangentWork.prices p).mul+(SEAFieldTangentWork.prices p).add+4
    | .div => 2*(SEAFieldTangentWork.prices p).div+(SEAFieldTangentWork.prices p).mul+(SEAFieldTangentWork.prices p).sub+4
    | .partialDerivative dx dy => SEATangentPartialWork.budget p bits rows columns dx dy

theorem raw_bounded (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramDomain.Safe invariant (raw csharp p input) (prices p bits input.length columns) where
  constant := fun n => lift_bounded _ _ _ (SEAFieldTangentWork.constant_complete csharp p positive n)
  unary := by
    intro operation a
    cases operation with
    | neg => exact lift_bounded _ _ _ (SEAFieldTangentWork.negative_complete csharp p positive a.val a.property)
    | power n => exact lift_bounded _ _ _ (SEAFieldTangentWork.exponent_complete csharp p positive a.val a.property n)
    | inverse | guard => exact ⟨fun _ _ => Nat.le_refl _,fun _ _ => ⟨True.intro,fun _ found => by cases found⟩⟩
  binary := by
    intro operation a b
    cases operation with
    | add => exact lift_bounded _ _ _ (SEAFieldTangentWork.add_complete csharp p positive a.val b.val a.property b.property)
    | sub => exact lift_bounded _ _ _ (SEAFieldTangentWork.sub_complete csharp p positive a.val b.val a.property b.property)
    | mul => exact lift_bounded _ _ _ (SEAFieldTangentWork.product_complete csharp p positive a.val b.val a.property b.property)
    | div => exact lift_bounded _ _ _ (SEAFieldTangentWork.quotient_complete csharp p positive a.val b.val a.property b.property)
    | partialDerivative dx dy => exact SEATangentPartialWork.complete_bounded csharp p positive a.val b.val a.property b.property dx dy columns bits input bounded

def arithmetic (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) : SEAProgramWork.Arithmetic (Jet p) State :=
  SEAProgramDomain.constrained (Valid p) invariant (raw csharp p input) (prices p bits input.length columns)
    (raw_bounded csharp p positive bits columns input bounded)

theorem safe (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramWork.Safe (arithmetic csharp p positive bits columns input bounded) (prices p bits input.length columns) :=
  SEAProgramDomain.sealed_bounded _ _ _ _ (raw_bounded csharp p positive bits columns input bounded)

noncomputable def mathematical (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) : SEAProgramSemantics.Arithmetic (DualNumber (ZMod p)) where
  constant := Int.cast
  unary := fun operation a => match operation with
    | .neg => -a
    | .power n => a^n
    | .inverse => a⁻¹
    | .guard => a
  binary := fun operation a b => match operation with
    | .add => a+b
    | .sub => a-b
    | .mul => a*b
    | .div => a*b⁻¹
    | .partialDerivative dx dy => SEAEtaSparsePartials59.evalAt
        (SEAElkiesPartialSemantics.mixed dx dy
          (SEAElkiesPartialSemantics.polynomial (Int.castRingHom _) (SEAElkiesPartialLayout.cells 0 input))) a b

theorem translate_neg {F : Type*} [Field F] (a : SEAFieldJet59.Jet F) :
    SEATangentPartialInstance.translate (SEAFieldJet59.neg a)= -SEATangentPartialInstance.translate a := rfl

theorem translate_inverse {F : Type*} [Field F] (a : SEAFieldJet59.Jet F) :
    SEATangentPartialInstance.translate (SEAFieldJet59.inv a)=(SEATangentPartialInstance.translate a)⁻¹ := by
  apply TrivSqZeroExt.ext
  · rfl
  · change -a.tangent/a.value^2= -((a.value⁻¹*a.tangent)*a.value⁻¹)
    simp only [div_eq_mul_inv,pow_two,mul_inv_rev]
    ring

theorem raw_meaning (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramDomain.Meaning invariant (raw csharp p input) (mathematical p input) (SEATangentPartialInstance.decode p) where
  constant := by
    intro n state good answer returned
    exact ((SEATangentPartialInstance.meaning csharp p n.natAbs.size 0).constant n (Nat.le_refl _) state good).2 answer returned |>.2
  unary := by
    intro operation a state good answer returned
    cases operation with
    | neg =>
        have mapped := congrArg SEATangentPartialInstance.translate (SEATangentSemantics.negative_meaning _ _
          (SEAFieldTangentWork.interprets csharp p) a.val answer returned)
        exact mapped.trans (translate_neg _)
    | power n =>
        exact ((SEATangentPartialInstance.meaning csharp p 0 n.size).power a.val n a.property (Nat.le_refl _) state good).2 answer returned |>.2
    | inverse | guard => cases returned
  binary := by
    intro operation a b state good answer returned
    cases operation with
    | add => exact ((SEATangentPartialInstance.meaning csharp p 0 0).add a.val b.val a.property b.property state good).2 answer returned |>.2
    | mul => exact ((SEATangentPartialInstance.meaning csharp p 0 0).mul a.val b.val a.property b.property state good).2 answer returned |>.2
    | sub =>
        have body := SEATangentSemantics.componentwise_meaning
          (SEAFieldTangentWork.arithmetic csharp p).sub (fun v : Int => (v : ZMod p)) (fun x y => x-y)
          (SEAFieldTangentWork.interprets csharp p).sub a.val b.val answer returned
        apply TrivSqZeroExt.ext
        · exact congrArg SEAFieldJet59.Jet.value body
        · exact congrArg SEAFieldJet59.Jet.tangent body
    | div =>
        have mapped := congrArg SEATangentPartialInstance.translate (SEATangentSemantics.quotient_meaning _ _
          (SEAFieldTangentWork.interprets csharp p) a.val b.val answer returned)
        rw [SEATangentPartialInstance.translate_mul,translate_inverse] at mapped
        exact mapped
    | partialDerivative dx dy =>
        exact (SEATangentPartialWork.complete_derivative csharp p a.val b.val a.property b.property
          dx dy columns bits input bounded state good).2 answer returned |>.2

theorem meaning (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramSemantics.Meaning (arithmetic csharp p (Fact.out : Nat.Prime p).pos bits columns input bounded)
      (mathematical p input) (fun a => SEATangentPartialInstance.decode p a.val) :=
  SEAProgramDomain.sealed_meaning _ _ _ _ (raw_bounded csharp p (Fact.out : Nat.Prime p).pos bits columns input bounded)
    _ _ (raw_meaning csharp p bits columns input bounded)

end Cryptopals.SEARegularJetInstance
