import SEAScalarTargetWork

set_option autoImplicit false

/-! The regular scalar route adds a zero guard and one standalone manual
inverse to the scalar instruction interface. Entry normalization preserves
the actual host distinction: Python uses remainder directly; CSharp calls
the constant callback. None of these bounds assumes a successful proposal. -/
namespace Cryptopals.SEARegularScalarInstance

open SEAStateResult SEAProgramWork SchoofCrtStepWork

abbrev Valid := SEAFieldTangentWork.Canonical
abbrev Scalar (p : Nat) := {value : Int // Valid p value}
abbrev State := {_state : Unit // True}
def invariant (_ : Unit) : Prop := True

def guard (value : Int) : Action Int Unit := fun state =>
  ⟨if value=0 then none else some value,state,charge value 0+3⟩

def guardBudget (p : Nat) : Nat := (2*p.size+1)^2+3

theorem guard_bounded (p : Nat) (value : Scalar p) :
    Bounded (Valid p) invariant (guardBudget p) (guard value.val) := by
  constructor
  · intro _ _
    exact Nat.add_le_add_right (charge_bound value.val 0 p.size
      (SEAFieldTangentWork.canonical_bits p value.val value.property) (by simp)) 3
  · intro _ _
    refine ⟨True.intro,?_⟩
    intro answer returned
    dsimp only [guard] at returned
    split at returned
    · contradiction
    · exact Option.some.inj returned ▸ value.property

theorem guard_zero_rejects : (guard 0 ()).value=none := rfl

theorem guard_returned (value answer : Int) (state : Unit) (returned : (guard value state).value=some answer) :
    answer=value ∧ value≠0 := by
  dsimp only [guard] at returned
  split at returned
  · contradiction
  next nonzero => exact ⟨(Option.some.inj returned).symm,nonzero⟩

def raw (csharp : Bool) (p : Nat) (input : List (List Int)) : SEAProgramDomain.Arithmetic Int Unit (Valid p) :=
  { SEAScalarTargetWork.raw csharp p input with
    unary := fun operation value => match operation with
      | .inverse => fun state =>
          let result := SEAFieldInverseWork.compute csharp p value.val
          ⟨result.value,state,result.work⟩
      | .guard => guard value.val
      | operation => (SEAScalarTargetWork.raw csharp p input).unary operation value }

def prices (p bits rows columns : Nat) : Prices :=
  { SEAScalarTargetWork.prices p bits rows columns with
    unary := fun operation => match operation with
      | .inverse => SEAFieldInverseWork.budget p p.size
      | .guard => guardBudget p
      | operation => (SEAScalarTargetWork.prices p bits rows columns).unary operation }

theorem raw_bounded (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramDomain.Safe invariant (raw csharp p input) (prices p bits input.length columns) where
  constant := (SEAScalarTargetWork.raw_bounded csharp p positive bits columns input bounded).constant
  binary := (SEAScalarTargetWork.raw_bounded csharp p positive bits columns input bounded).binary
  unary := by
    intro operation value
    cases operation with
    | neg => exact (SEAScalarTargetWork.raw_bounded csharp p positive bits columns input bounded).unary .neg value
    | power n => exact (SEAScalarTargetWork.raw_bounded csharp p positive bits columns input bounded).unary (.power n) value
    | guard => exact guard_bounded p value
    | inverse =>
        refine ⟨fun _ _ => SEAFieldInverseWork.complete_cost csharp p p.size value.val
          (SEAFieldTangentWork.canonical_bits p value.val value.property),?_⟩
        intro _ _
        exact ⟨True.intro,fun answer returned => (SEAFieldInverseWork.returned_canonical csharp p value.val answer returned).2⟩

def arithmetic (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramWork.Arithmetic (Scalar p) State :=
  SEAProgramDomain.constrained (Valid p) invariant (raw csharp p input) (prices p bits input.length columns)
    (raw_bounded csharp p positive bits columns input bounded)

theorem safe (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramWork.Safe (arithmetic csharp p positive bits columns input bounded) (prices p bits input.length columns) :=
  SEAProgramDomain.sealed_bounded _ _ _ _ (raw_bounded csharp p positive bits columns input bounded)

noncomputable def mathematical (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) : SEAProgramSemantics.Arithmetic (ZMod p) where
  constant := Int.cast
  unary := fun operation value => match operation with
    | .neg => -value
    | .inverse => value⁻¹
    | .guard => value
    | .power n => value^n
  binary := fun operation left right => match operation with
    | .add => left+right
    | .sub => left-right
    | .mul => left*right
    | .div => left/right
    | .partialDerivative dx dy => SEAEtaSparsePartials59.evalAt
        (SEAElkiesPartialSemantics.mixed dx dy
          (SEAElkiesPartialSemantics.polynomial (Int.castRingHom _) (SEAElkiesPartialLayout.cells 0 input))) left right

theorem raw_meaning (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) :
    SEAProgramDomain.Meaning invariant (raw csharp p input) (mathematical p input) (fun value : Int => (value : ZMod p)) where
  constant := by
    intro n state _ value returned
    exact (SEAFieldTangentWork.interprets csharp p).constant n value returned
  unary := by
    intro operation x state _ value returned
    cases operation with
    | neg => exact (SEAFieldTangentWork.interprets csharp p).neg x.val value returned
    | power n => exact (SEAFieldTangentWork.interprets csharp p).power x.val n value returned
    | inverse => exact SEAFieldInverseWork.returned_field_inverse csharp p x.val value returned
    | guard => exact congrArg (fun v : Int => (v : ZMod p)) (guard_returned x.val value state returned).1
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

theorem meaning (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramSemantics.Meaning (arithmetic csharp p (Fact.out : Nat.Prime p).pos bits columns input bounded)
      (mathematical p input) (fun value => (value.val : ZMod p)) :=
  SEAProgramDomain.sealed_meaning _ _ _ _ (raw_bounded csharp p (Fact.out : Nat.Prime p).pos bits columns input bounded)
    _ _ (raw_meaning csharp p input)

def inputRaw (csharp : Bool) (p : Nat) (value : Int) : Action Int Unit := fun state =>
  ⟨some (SEAFieldScalarWork.normalize csharp p value),state,
    SEAFieldScalarWork.normalizeCost csharp p value+(if csharp then 1 else 0)⟩

def inputBudget (csharp : Bool) (p : Nat) (value : Int) : Nat :=
  SEAFieldScalarWork.normalizeBudget p value.natAbs.size+(if csharp then 1 else 0)

theorem input_bounded (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    Bounded (Valid p) invariant (inputBudget csharp p value) (inputRaw csharp p value) := by
  refine ⟨fun _ _ => Nat.add_le_add_right (SEAFieldScalarWork.normalize_complete_cost csharp p value.natAbs.size positive value (Nat.le_refl _)) _,?_⟩
  intro _ _
  refine ⟨True.intro,?_⟩
  intro answer returned
  have equal := Option.some.inj returned
  rw [← equal]
  exact SEAFieldScalarWork.normalize_canonical csharp p positive value

def inputValue (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) : Action (Scalar p) State :=
  SEAProgramSeal.constrain (Valid p) invariant _ (inputRaw csharp p value) (input_bounded csharp p positive value)

theorem input_closed (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    Bounded (fun _ => True) (fun _ => True) (inputBudget csharp p value) (inputValue csharp p positive value) :=
  SEAProgramSeal.bounded _ _ _ _ (input_bounded csharp p positive value)

theorem input_field (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) (state : State) (answer : Scalar p)
    (returned : (inputValue csharp p positive value state).value=some answer) : (answer.val : ZMod p)=(value : ZMod p) := by
  have found := SEAProgramSeal.returned_projection _ _ _ _ (input_bounded csharp p positive value) state answer returned
  have equal := Option.some.inj found
  rw [← equal]
  exact SEAFieldScalarWork.normalize_field csharp p positive value

end Cryptopals.SEARegularScalarInstance
