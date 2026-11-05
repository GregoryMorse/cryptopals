import SEAProgramValueAgreement
import SEAQuotientHostValues
import SEAQuotientTargetWork

set_option autoImplicit false
set_option Elab.async false

/-! Both actual quotient interpreters return the same value or None even
with different correct retained caches. Costs and cache contents may
differ. Agreement includes failed inverse/division and sparse partials. -/
namespace Cryptopals.SEAQuotientProgramAgreement

open SchoofIntBridge SchoofCanonicalCoefficients SchoofModularProductWork SchoofSignedProductWork SEAStateResult

theorem option_subtype_injective {T : Type} (valid : T → Prop)
    (left right : Option {value : T // valid value})
    (same : left.map Subtype.val=right.map Subtype.val) : left=right := by
  cases left with
  | none =>
      cases right with
      | none => rfl
      | some value => cases same
  | some x =>
      cases right with
      | none => cases same
      | some y => exact congrArg some (Subtype.ext (Option.some.inj same))

theorem sealed_agreement {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (leftPrice rightPrice : Nat) (left right : Action T S)
    (leftSafe : Bounded valid invariant leftPrice left) (rightSafe : Bounded valid invariant rightPrice right)
    (ls rs : {state : S // invariant state}) (same : (left ls.val).value=(right rs.val).value) :
    (SEAProgramSeal.constrain valid invariant leftPrice left leftSafe ls).value=
      (SEAProgramSeal.constrain valid invariant rightPrice right rightSafe rs).value := by
  apply option_subtype_injective
  rw [SEAProgramSeal.value_projection,SEAProgramSeal.value_projection]
  exact same

theorem execute_agreement (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (canonical : Canonical p initial) (positive : 0 < initial.length)
    (operation : SEAQuotientArithmeticWork.Operation) (x y : List Int)
    (hx : normalizeFieldArray p x=x) (hy : normalizeFieldArray p y=y) (ls rs : Cache)
    (hl : Reciprocal p initial ls) (hr : Reciprocal p initial rs) :
    (SEAQuotientArithmeticWork.execute false p initial canonical positive operation x y hy ls).value=
      (SEAQuotientArithmeticWork.execute true p initial canonical positive operation x y hy rs).value := by
  cases operation with
  | constant n => exact congrArg some (SEAQuotientConstantWork.host_values_agree p initial n ls rs positive canonical hl hr)
  | add => exact congrArg some (SEAQuotientHostValues.add_agreement p initial x y ls rs canonical hl hr)
  | sub => exact congrArg some (SEAQuotientHostValues.sub_agreement p initial x y ls rs canonical hy hl hr)
  | mul => exact congrArg some (SEAQuotientProductWork.host_values_agree p initial x y ls rs canonical hl hr)
  | div => exact SEAQuotientHostValues.division_agreement p initial x y ls rs canonical positive hy hl hr
  | neg =>
      change some (SchoofCanonicalNegationWork.host false p x)=some (SchoofCanonicalNegationWork.host true p x)
      rw [SchoofCanonicalNegationWork.host_eq_source false p (Fact.out : Nat.Prime p).pos x hx,
        SchoofCanonicalNegationWork.host_eq_source true p (Fact.out : Nat.Prime p).pos x hx]
  | power n => exact congrArg some (SEAQuotientPowerWork.host_values_agree p initial n x ls rs canonical hl hr)

theorem arithmetic_agreement (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (rows : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded rows columns bits) :
    SEAProgramValueAgreement.Agreement
      (SEAQuotientTargetWork.arithmetic false p height within initial canonical positive bits columns rows bounded)
      (SEAQuotientTargetWork.arithmetic true p height within initial canonical positive bits columns rows bounded) where
  constant := by
    intro n ls rs
    apply sealed_agreement _ _ _ _ _ _
      ((SEAQuotientTargetWork.raw_bounded false p height within initial canonical positive bits columns rows bounded).constant n)
      ((SEAQuotientTargetWork.raw_bounded true p height within initial canonical positive bits columns rows bounded).constant n) ls rs
    exact execute_agreement p initial canonical positive (.constant n) [] [] rfl rfl ls.val rs.val ls.property.2 rs.property.2
  unary := by
    intro operation x ls rs
    apply sealed_agreement _ _ _ _ _ _
      ((SEAQuotientTargetWork.raw_bounded false p height within initial canonical positive bits columns rows bounded).unary operation x)
      ((SEAQuotientTargetWork.raw_bounded true p height within initial canonical positive bits columns rows bounded).unary operation x) ls rs
    cases operation with
    | neg => exact execute_agreement p initial canonical positive .neg x.val [] x.property.1 rfl ls.val rs.val ls.property.2 rs.property.2
    | power n => exact execute_agreement p initial canonical positive (.power n) x.val [] x.property.1 rfl ls.val rs.val ls.property.2 rs.property.2
    | inverse | guard => rfl
  binary := by
    intro operation x y ls rs
    apply sealed_agreement _ _ _ _ _ _
      ((SEAQuotientTargetWork.raw_bounded false p height within initial canonical positive bits columns rows bounded).binary operation x y)
      ((SEAQuotientTargetWork.raw_bounded true p height within initial canonical positive bits columns rows bounded).binary operation x y) ls rs
    cases operation with
    | add => exact execute_agreement p initial canonical positive .add x.val y.val x.property.1 y.property.1 ls.val rs.val ls.property.2 rs.property.2
    | sub => exact execute_agreement p initial canonical positive .sub x.val y.val x.property.1 y.property.1 ls.val rs.val ls.property.2 rs.property.2
    | mul => exact execute_agreement p initial canonical positive .mul x.val y.val x.property.1 y.property.1 ls.val rs.val ls.property.2 rs.property.2
    | div => exact execute_agreement p initial canonical positive .div x.val y.val x.property.1 y.property.1 ls.val rs.val ls.property.2 rs.property.2
    | partialDerivative dx dy =>
        exact SEAQuotientPartialWork.host_options_agree p height within initial canonical positive x.val y.val x.property y.property
          dx dy columns bits rows bounded ls.val rs.val ls.property rs.property

theorem target_agreement (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (rows : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded rows columns bits)
    (ell s : Nat) (a b g : {value : List Int // SEAQuotientTargetWork.Valid p initial.length value})
    (ls rs : {state : Cache // SEAQuotientTargetWork.Invariant p initial state}) :
    (SEAGenericTargetProgram.compute (SEAQuotientTargetWork.arithmetic false p height within initial canonical positive bits columns rows bounded)
      ell s a b g ls).value=
    (SEAGenericTargetProgram.compute (SEAQuotientTargetWork.arithmetic true p height within initial canonical positive bits columns rows bounded)
      ell s a b g rs).value :=
  SEAProgramValueAgreement.finish_agreement _ _
    (arithmetic_agreement p height within initial canonical positive bits columns rows bounded) _ _ _ _ ls rs

end Cryptopals.SEAQuotientProgramAgreement
