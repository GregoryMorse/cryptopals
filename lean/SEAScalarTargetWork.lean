import SEAProgramDomain
import SEAGenericTargetProgram
import SEAFieldTangentWork
import SEAElkiesPartialWork

set_option autoImplicit false

/-! Complete generic scalar-target work from the original field modulus and
eta coefficient bounds. Every primitive is the previously proved manual
body. Rejected divisions retain their work. The two unused instruction tags
inverse/guard reject; the literal generic schedule never contains them. -/
namespace Cryptopals.SEAScalarTargetWork

open SEAStateResult SEAProgramWork

abbrev Valid := SEAFieldTangentWork.Canonical

def invariant (_ : Unit) : Prop := True

def raw (csharp : Bool) (p : Nat) (input : List (List Int)) : SEAProgramDomain.Arithmetic Int Unit (Valid p) where
  constant := fun n => lift ((SEAFieldTangentWork.arithmetic csharp p).constant n)
  unary := fun operation value => match operation with
    | .neg => lift ((SEAFieldTangentWork.arithmetic csharp p).neg value.val)
    | .power n => lift ((SEAFieldTangentWork.arithmetic csharp p).power value.val n)
    | .inverse | .guard => lift ⟨none,0⟩
  binary := fun operation left right => match operation with
    | .add => lift ((SEAFieldTangentWork.arithmetic csharp p).add left.val right.val)
    | .sub => lift ((SEAFieldTangentWork.arithmetic csharp p).sub left.val right.val)
    | .mul => lift ((SEAFieldTangentWork.arithmetic csharp p).mul left.val right.val)
    | .div => lift ((SEAFieldTangentWork.arithmetic csharp p).div left.val right.val)
    | .partialDerivative dx dy => fun state =>
        let result := SEAElkiesPartialWork.compute true csharp p left.val right.val dx dy input
        ⟨some result.value,state,result.work⟩

def prices (p bits rows columns : Nat) : Prices where
  constant := (SEAFieldTangentWork.prices p).constant
  unary := fun operation => match operation with
    | .neg => (SEAFieldTangentWork.prices p).neg
    | .power n => (SEAFieldTangentWork.prices p).power n
    | .inverse | .guard => 0
  binary := fun operation => match operation with
    | .add => (SEAFieldTangentWork.prices p).add
    | .sub => (SEAFieldTangentWork.prices p).sub
    | .mul => (SEAFieldTangentWork.prices p).mul
    | .div => (SEAFieldTangentWork.prices p).div
    | .partialDerivative dx dy => SEAElkiesPartialWork.budget true p bits p.size p.size rows columns dx dy

theorem raw_bounded (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramDomain.Safe invariant (raw csharp p input) (prices p bits input.length columns) where
  constant := fun n => lift_bounded _ _ _ ((SEAFieldTangentWork.safe csharp p positive).constant n)
  unary := by
    intro operation value
    cases operation with
    | neg => exact lift_bounded _ _ _ ((SEAFieldTangentWork.safe csharp p positive).neg value.val value.property)
    | power n => exact lift_bounded _ _ _ ((SEAFieldTangentWork.safe csharp p positive).power value.val n value.property)
    | inverse | guard =>
        exact ⟨fun _ _ => Nat.le_refl _,fun _ _ => ⟨True.intro,fun _ found => by cases found⟩⟩
  binary := by
    intro operation left right
    cases operation with
    | add => exact lift_bounded _ _ _ ((SEAFieldTangentWork.safe csharp p positive).add left.val right.val left.property right.property)
    | sub => exact lift_bounded _ _ _ ((SEAFieldTangentWork.safe csharp p positive).sub left.val right.val left.property right.property)
    | mul => exact lift_bounded _ _ _ ((SEAFieldTangentWork.safe csharp p positive).mul left.val right.val left.property right.property)
    | div => exact lift_bounded _ _ _ ((SEAFieldTangentWork.safe csharp p positive).div left.val right.val left.property right.property)
    | partialDerivative dx dy =>
        refine ⟨?_,fun _ _ => ⟨True.intro,?_⟩⟩
        · intro _ _
          exact SEAElkiesPartialWork.complete_cost true csharp p bits p.size p.size columns dx dy positive left.val right.val input bounded
            (SEAFieldTangentWork.canonical_bits p left.val left.property) (SEAFieldTangentWork.canonical_bits p right.val right.property)
        · intro value returned
          have equal := Option.some.inj returned
          rw [← equal]
          exact SEAElkiesPartialWork.result_canonical true csharp p positive left.val right.val dx dy input

def arithmetic (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :=
  SEAProgramDomain.constrained (Valid p) invariant (raw csharp p input) (prices p bits input.length columns)
    (raw_bounded csharp p positive bits columns input bounded)

noncomputable def mathematical (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) : SEAElkiesProposalProgram59.Arithmetic (ZMod p) where
  natural := Nat.cast
  add := (·+·)
  sub := (·-·)
  mul := (·*·)
  div := (·/·)
  neg := Neg.neg
  power := (·^·)
  modularPartial := fun x y dx dy => SEAEtaSparsePartials59.evalAt
    (SEAElkiesPartialSemantics.mixed dx dy
      (SEAElkiesPartialSemantics.polynomial (Int.castRingHom _) (SEAElkiesPartialLayout.cells 0 input))) x y

theorem signed_constant (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) (n : Int) :
    (SEAGenericTargetProgram.pureArithmetic (mathematical p input)).constant n=(n : ZMod p) := by
  cases n with
  | ofNat n => simp [SEAGenericTargetProgram.pureArithmetic,mathematical]
  | negSucc n =>
      simp only [SEAGenericTargetProgram.pureArithmetic,mathematical,
        Int.negSucc_lt_zero,ite_true,Int.natAbs_negSucc,Int.cast_negSucc]

theorem raw_meaning (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) :
    SEAProgramDomain.Meaning invariant (raw csharp p input) (SEAGenericTargetProgram.pureArithmetic (mathematical p input))
      (fun value : Int => (value : ZMod p)) where
  constant := by
    intro n state _ value returned
    rw [signed_constant]
    exact (SEAFieldTangentWork.interprets csharp p).constant n value returned
  unary := by
    intro operation x state _ value returned
    cases operation with
    | neg => exact (SEAFieldTangentWork.interprets csharp p).neg x.val value returned
    | power n => exact (SEAFieldTangentWork.interprets csharp p).power x.val n value returned
    | inverse | guard => cases returned
  binary := by
    intro operation x y state _ value returned
    cases operation with
    | add => exact (SEAFieldTangentWork.interprets csharp p).add x.val y.val value returned
    | sub => exact (SEAFieldTangentWork.interprets csharp p).sub x.val y.val value returned
    | mul => exact (SEAFieldTangentWork.interprets csharp p).mul x.val y.val value returned
    | div => exact (SEAFieldTangentWork.interprets csharp p).div x.val y.val value returned
    | partialDerivative dx dy =>
        have equal := Option.some.inj returned
        rw [← equal]
        exact SEAElkiesPartialWork.result_derivative true csharp p (Fact.out : Nat.Prime p).pos x.val y.val dx dy input

theorem complete_bounded (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (a b g : {value : Int // Valid p value}) :
    Bounded (fun _ => True) (fun _ => True)
      (SEAGenericTargetProgram.budget (prices p bits input.length columns) ell s)
      (SEAGenericTargetProgram.compute (arithmetic csharp p positive bits columns input bounded) ell s a b g) :=
  SEAGenericTargetProgram.complete_bounded _ _ (SEAProgramDomain.sealed_bounded _ _ _ _
    (raw_bounded csharp p positive bits columns input bounded)) ell s a b g

theorem returned_formula (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (a b g : {value : Int // Valid p value}) (state : {state : Unit // invariant state})
    (answer : List {value : Int // Valid p value})
    (returned : (SEAGenericTargetProgram.compute (arithmetic csharp p (Fact.out : Nat.Prime p).pos bits columns input bounded)
      ell s a b g state).value=some answer) :
    answer.map (fun value => (value.val : ZMod p))=
      let target := SEAElkiesProposalProgram59.genericProposal (mathematical p input) ell s (a.val : ZMod p) (b.val : ZMod p) (g.val : ZMod p)
      [target.a,target.b,target.coordinateSum] :=
  SEAGenericTargetProgram.returned_formula _ _ _ (SEAProgramDomain.sealed_meaning _ _ _ _
    (raw_bounded csharp p (Fact.out : Nat.Prime p).pos bits columns input bounded) _ _ (raw_meaning csharp p input))
    ell s a b g state answer returned

end Cryptopals.SEAScalarTargetWork
