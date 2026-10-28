import SEATangentWork
import SEAFieldJet59

set_option autoImplicit false

/-! Algebraic meaning of the literal cached value/tangent bodies. No
characteristic-zero assumption is used: the integer exponent coefficient
is interpreted in the same field, including positive characteristic. -/
namespace Cryptopals.SEATangentSemantics

open SEAWorkResult SEATangentWork

variable {T F : Type*} [Field F]

structure Interprets (ops : Arithmetic T) (decode : T → F) : Prop where
  constant : ∀ n result, (ops.constant n).value=some result → decode result=(n : F)
  add : ∀ a b result, (ops.add a b).value=some result → decode result=decode a+decode b
  sub : ∀ a b result, (ops.sub a b).value=some result → decode result=decode a-decode b
  mul : ∀ a b result, (ops.mul a b).value=some result → decode result=decode a*decode b
  div : ∀ a b result, (ops.div a b).value=some result → decode result=decode a/decode b
  neg : ∀ a result, (ops.neg a).value=some result → decode result= -decode a
  power : ∀ a n result, (ops.power a n).value=some result → decode result=decode a^n

def decodeJet (decode : T → F) (jet : Jet T) : SEAFieldJet59.Jet F :=
  ⟨decode jet.1,decode jet.2⟩

theorem constant_meaning (ops : Arithmetic T) (decode : T → F) (correct : Interprets ops decode)
    (n : Int) (result : Jet T) (returned : (constant ops n).value=some result) :
    decodeJet decode result=⟨(n : F),0⟩ := by
  obtain ⟨value,hv,later⟩ := returned_bind _ _ _ returned
  obtain ⟨tangent,ht,last⟩ := returned_bind _ _ _ later
  have equal : (value,tangent)=result := Option.some.inj last
  cases equal
  apply SEAFieldJet59.Jet.ext
  · exact correct.constant n value hv
  · change decode tangent=0
    simpa only [Int.cast_zero] using correct.constant 0 tangent ht

omit [Field F] in
theorem componentwise_meaning (op : T → T → Result T) (decode : T → F) (combine : F → F → F)
    (correct : ∀ a b result, (op a b).value=some result → decode result=combine (decode a) (decode b))
    (a b result : Jet T) (returned : (componentwise op a b).value=some result) :
    decodeJet decode result=
      ⟨combine (decode a.1) (decode b.1),combine (decode a.2) (decode b.2)⟩ := by
  obtain ⟨value,hv,later⟩ := returned_bind _ _ _ returned
  obtain ⟨tangent,ht,last⟩ := returned_bind _ _ _ later
  have equal : (value,tangent)=result := Option.some.inj last
  cases equal
  exact SEAFieldJet59.Jet.ext (correct _ _ _ hv) (correct _ _ _ ht)

theorem add_meaning (ops : Arithmetic T) (decode : T → F) (correct : Interprets ops decode)
    (a b result : Jet T) (returned : (componentwise ops.add a b).value=some result) :
    decodeJet decode result=SEAFieldJet59.add (decodeJet decode a) (decodeJet decode b) :=
  componentwise_meaning ops.add decode (·+·) correct.add a b result returned

theorem sub_meaning (ops : Arithmetic T) (decode : T → F) (correct : Interprets ops decode)
    (a b result : Jet T) (returned : (componentwise ops.sub a b).value=some result) :
    decodeJet decode result=SEAFieldJet59.add (decodeJet decode a)
      (SEAFieldJet59.neg (decodeJet decode b)) := by
  have resultLaw := componentwise_meaning ops.sub decode (·-·) correct.sub a b result returned
  simpa only [SEAFieldJet59.add,SEAFieldJet59.neg,decodeJet,sub_eq_add_neg] using resultLaw

theorem negative_meaning (ops : Arithmetic T) (decode : T → F) (correct : Interprets ops decode)
    (a result : Jet T) (returned : (negative ops a).value=some result) :
    decodeJet decode result=SEAFieldJet59.neg (decodeJet decode a) := by
  obtain ⟨value,hv,later⟩ := returned_bind _ _ _ returned
  obtain ⟨tangent,ht,last⟩ := returned_bind _ _ _ later
  have equal : (value,tangent)=result := Option.some.inj last
  cases equal
  exact SEAFieldJet59.Jet.ext (correct.neg _ _ hv) (correct.neg _ _ ht)

theorem product_meaning (ops : Arithmetic T) (decode : T → F) (correct : Interprets ops decode)
    (a b result : Jet T) (returned : (product ops a b).value=some result) :
    decodeJet decode result=SEAFieldJet59.mul (decodeJet decode a) (decodeJet decode b) := by
  obtain ⟨value,hv,later⟩ := returned_bind _ _ _ returned
  obtain ⟨left,hl,later⟩ := returned_bind _ _ _ later
  obtain ⟨right,hr,later⟩ := returned_bind _ _ _ later
  obtain ⟨tangent,ht,last⟩ := returned_bind _ _ _ later
  have equal : (value,tangent)=result := Option.some.inj last
  cases equal
  apply SEAFieldJet59.Jet.ext
  · exact correct.mul _ _ _ hv
  · change decode tangent=decode a.2*decode b.1+decode a.1*decode b.2
    rw [correct.add _ _ _ ht,correct.mul _ _ _ hl,correct.mul _ _ _ hr]

theorem quotient_cached_meaning (ops : Arithmetic T) (decode : T → F) (correct : Interprets ops decode)
    (a b result : Jet T) (returned : (quotient ops a b).value=some result) :
    decodeJet decode result=
      ⟨decode a.1/decode b.1,
        (decode a.2-(decode a.1/decode b.1)*decode b.2)/decode b.1⟩ := by
  obtain ⟨value,product,numerator,hv,hp,hn,ht,equal⟩ := quotient_second_attempt ops a b result returned
  apply SEAFieldJet59.Jet.ext
  · change decode result.1=_
    rw [← equal,correct.div _ _ _ hv]
  · change decode result.2=_
    rw [correct.div _ _ _ ht,correct.sub _ _ _ hn,correct.mul _ _ _ hp,correct.div _ _ _ hv]

theorem cached_quotient_rule (a b da db : F) :
    (da-(a/b)*db)/b=da*b⁻¹+a*(-db/b^2) := by
  simp only [div_eq_mul_inv,pow_two]
  ring

theorem quotient_meaning (ops : Arithmetic T) (decode : T → F) (correct : Interprets ops decode)
    (a b result : Jet T) (returned : (quotient ops a b).value=some result) :
    decodeJet decode result=SEAFieldJet59.mul (decodeJet decode a)
      (SEAFieldJet59.inv (decodeJet decode b)) := by
  rw [quotient_cached_meaning ops decode correct a b result returned]
  apply SEAFieldJet59.Jet.ext
  · exact div_eq_mul_inv _ _
  · exact cached_quotient_rule _ _ _ _

theorem exponent_meaning (ops : Arithmetic T) (decode : T → F) (correct : Interprets ops decode)
    (a result : Jet T) (n : Nat) (returned : (exponent ops a n).value=some result) :
    decodeJet decode result=⟨decode a.1^n,(n : F)*decode a.1^(n-1)*decode a.2⟩ := by
  unfold exponent at returned
  dsimp only at returned
  obtain ⟨value,hv,later⟩ := returned_bind _ _ _ returned
  by_cases zero : n=0
  · simp only [zero,ite_true] at later
    obtain ⟨tangent,ht,last⟩ := returned_bind _ _ _ later
    have equal : (value,tangent)=result := Option.some.inj last
    cases equal
    apply SEAFieldJet59.Jet.ext
    · exact correct.power _ _ _ hv
    · change decode tangent=_
      rw [correct.constant _ _ ht]
      simp only [zero,Nat.cast_zero,Int.cast_zero,zero_mul]
  · simp only [zero,ite_false] at later
    obtain ⟨coefficient,hc,later⟩ := returned_bind _ _ _ later
    obtain ⟨previous,hp,later⟩ := returned_bind _ _ _ later
    obtain ⟨scaled,hs,later⟩ := returned_bind _ _ _ later
    obtain ⟨tangent,ht,last⟩ := returned_bind _ _ _ later
    have equal : (value,tangent)=result := Option.some.inj last
    cases equal
    apply SEAFieldJet59.Jet.ext
    · exact correct.power _ _ _ hv
    · change decode tangent=_
      rw [correct.mul _ _ _ ht,correct.mul _ _ _ hs,correct.constant _ _ hc,correct.power _ _ _ hp]
      simp only [Int.cast_natCast]

end Cryptopals.SEATangentSemantics
