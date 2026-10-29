import SEAQuotientTargetWork

set_option autoImplicit false

/-! Generic target semantics in the entire quotient ring. A checked
inverse is the unique multiplicative inverse of its divisor in that ring;
evaluation only at field-valued roots is deliberately not used. Thus
repeated factors, nilpotents and nonunit rejection remain meaningful. -/
namespace Cryptopals.SEAQuotientTargetSemantics

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofModularProductWork SEAQuotientTargetWork

abbrev Value (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) := AdjoinRoot (denote p (initial++[1]))

noncomputable abbrev decode := SEAQuotientPartialInstance.decode

theorem inverse_unique {R : Type*} [CommRing R] (value candidate : R) (certificate : value*candidate=1) :
    candidate=Ring.inverse value := by
  have unit : IsUnit value := IsUnit.of_mul_eq_one candidate certificate
  calc
    candidate=1*candidate := (one_mul _).symm
    _=(Ring.inverse value*value)*candidate := by rw [Ring.inverse_mul_cancel value unit]
    _=Ring.inverse value*(value*candidate) := mul_assoc _ _ _
    _=Ring.inverse value := by rw [certificate,mul_one]

theorem inverse_decodes (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value : List Int)
    (canonical : Canonical p initial) (positive : 0 < initial.length)
    (normalized : normalizeFieldArray p value=value) (state : Cache) (answer : List Int)
    (returned : (SEAQuotientInverseWork.step csharp p initial value canonical positive normalized state).value=some answer) :
    decode p initial answer=Ring.inverse (decode p initial value) :=
  inverse_unique _ _ (SEAQuotientInverseAgreement.certificate_in_quotient p initial value answer
    (SEAQuotientInverseWork.returned_certificate csharp p initial value canonical positive normalized state answer returned))

theorem division_decodes (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int)
    (canonical : Canonical p initial) (positive : 0 < initial.length)
    (normalized : normalizeFieldArray p right=right) (state : Cache) (good : Invariant p initial state)
    (answer : List Int) (returned : (SEAQuotientDivisionWork.step csharp p initial left right canonical positive normalized state).value=some answer) :
    decode p initial answer=decode p initial left*Ring.inverse (decode p initial right) := by
  obtain ⟨inverse,found,equal,_⟩ := SEAQuotientDivisionWork.returned_product csharp p initial left right canonical positive normalized state answer returned
  have inverseLaw := inverse_decodes csharp p initial right canonical positive normalized state inverse found
  rw [← equal]
  change AdjoinRoot.mk _ (denote p (SEAQuotientProductWork.step csharp p initial left inverse state).value)=_
  rw [SEAQuotientProductWork.value_polynomial csharp p initial left inverse state canonical good.2,
    SEAQuotientPartialInstance.project_remainder,map_mul]
  exact congrArg (fun x => decode p initial left*x) inverseLaw

theorem negation_decodes (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value : List Int)
    (normalized : normalizeFieldArray p value=value) :
    decode p initial (SchoofCanonicalNegationWork.host csharp p value)= -decode p initial value := by
  change AdjoinRoot.mk _ (denote p (SchoofCanonicalNegationWork.host csharp p value))= -AdjoinRoot.mk _ (denote p value)
  rw [SchoofCanonicalNegationWork.host_eq_source csharp p (Fact.out : Nat.Prime p).pos value normalized]
  have translated : denote p (sourceIntegerNeg p value)= -denote p value := sourceIntegerNeg_correct p value
  rw [translated,map_neg]

noncomputable def mathematical (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (input : List (List Int)) :
    SEAElkiesProposalProgram59.Arithmetic (Value p initial) where
  natural := Nat.cast
  add := (·+·)
  sub := (·-·)
  mul := (·*·)
  div := fun left right => left*Ring.inverse right
  neg := Neg.neg
  power := (·^·)
  modularPartial := fun x y dx dy => SEAEtaSparsePartials59.evalAt
    (SEAElkiesPartialSemantics.mixed dx dy
      (SEAElkiesPartialSemantics.polynomial (Int.castRingHom _) (SEAElkiesPartialLayout.cells 0 input))) x y

theorem signed_constant (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (input : List (List Int)) (n : Int) :
    (SEAGenericTargetProgram.pureArithmetic (mathematical p initial input)).constant n=(n : Value p initial) := by
  cases n with
  | ofNat n => simp [SEAGenericTargetProgram.pureArithmetic,mathematical]
  | negSucc n =>
      simp only [SEAGenericTargetProgram.pureArithmetic,mathematical,
        Int.negSucc_lt_zero,ite_true,Int.natAbs_negSucc,Int.cast_negSucc]

theorem raw_meaning (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramDomain.Meaning (Invariant p initial) (raw csharp p initial canonical positive input)
      (SEAGenericTargetProgram.pureArithmetic (mathematical p initial input)) (decode p initial) where
  constant := by
    intro n state good answer returned
    rw [signed_constant]
    exact ((SEAQuotientPartialInstance.meaning csharp p height n.natAbs.size 0 within initial canonical positive).constant n (Nat.le_refl _) state good).2 answer returned |>.2
  unary := by
    intro operation x state good answer returned
    cases operation with
    | neg =>
        have equal := Option.some.inj returned
        rw [← equal]
        exact negation_decodes csharp p initial x.val x.property.1
    | power n =>
        exact ((SEAQuotientPartialInstance.meaning csharp p height 0 n.size within initial canonical positive).power x.val n x.property (Nat.le_refl _) state good).2 answer returned |>.2
    | inverse | guard => cases returned
  binary := by
    intro operation x y state good answer returned
    cases operation with
    | add =>
        exact ((SEAQuotientPartialInstance.meaning csharp p height 0 0 within initial canonical positive).add x.val y.val x.property y.property state good).2 answer returned |>.2
    | sub =>
        have equal := Option.some.inj returned
        rw [← equal]
        change AdjoinRoot.mk _ (denote p (SEAQuotientSumWork.sub csharp p initial x.val y.val state).value)=_
        rw [SEAQuotientSumWork.sub_polynomial csharp p initial x.val y.val state y.property.1 canonical good.2,
          SEAQuotientPartialInstance.project_remainder,map_sub]
        rfl
    | mul =>
        exact ((SEAQuotientPartialInstance.meaning csharp p height 0 0 within initial canonical positive).mul x.val y.val x.property y.property state good).2 answer returned |>.2
    | div => exact division_decodes csharp p initial x.val y.val canonical positive y.property.1 state good answer returned
    | partialDerivative dx dy =>
        exact ((SEAQuotientPartialWork.complete_derivative csharp p height within initial canonical positive x.val y.val x.property y.property
          dx dy columns bits input bounded state good).2 answer returned).2

theorem returned_formula (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (a b g : {value : List Int // Valid p initial.length value})
    (state : {state : Cache // Invariant p initial state}) (answer : List {value : List Int // Valid p initial.length value})
    (returned : (SEAGenericTargetProgram.compute (arithmetic csharp p height within initial canonical positive bits columns input bounded)
      ell s a b g state).value=some answer) :
    answer.map (fun value => decode p initial value.val)=
      let target := SEAElkiesProposalProgram59.genericProposal (mathematical p initial input) ell s
        (decode p initial a.val) (decode p initial b.val) (decode p initial g.val)
      [target.a,target.b,target.coordinateSum] :=
  SEAGenericTargetProgram.returned_formula _ _ _ (SEAProgramDomain.sealed_meaning _ _ _ _
    (raw_bounded csharp p height within initial canonical positive bits columns input bounded) _ _
    (raw_meaning csharp p height within initial canonical positive bits columns input bounded)) ell s a b g state answer returned

end Cryptopals.SEAQuotientTargetSemantics
