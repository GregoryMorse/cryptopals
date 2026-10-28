import SEAFieldTangentWork

set_option autoImplicit false

/-! The value/tangent quotient introduces no new unit restriction. Its
two actual scalar divisions use exactly the same original value divisor,
including over composite moduli. The positive-characteristic derivative
rule is connected directly to those guarded scalar computations. -/
namespace Cryptopals.SEAFieldTangentDomain

open SEAWorkResult SEATangentWork SEAFieldTangentWork

theorem quotient_same_domain (csharp : Bool) (p : Nat) (a b : Jet Int) :
    (quotient (arithmetic csharp p) a b).value.isSome=
      (SEAFieldDivisionWork.compute csharp p a.1 b.1).value.isSome := by
  cases found : (SEAFieldInverseWork.compute csharp p b.1).value <;>
    simp only [quotient,arithmetic,SEAFieldDivisionWork.compute,found,
      SEAWorkResult.bind,scalar,SEAWorkResult.pure,Option.isSome_none,Option.isSome_some]

theorem quotient_success_iff (csharp : Bool) (p : Nat) (a b : Jet Int) :
    (quotient (arithmetic csharp p) a b).value.isSome=true ↔
      1 < p ∧ Nat.Coprime (b.1 % (p : Int)).toNat p := by
  rw [quotient_same_domain,SEAFieldDivisionWork.success_iff]

theorem prime_quotient_domain (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Jet Int) :
    (quotient (arithmetic csharp p) a b).value.isSome=true ↔ (b.1 : ZMod p) ≠ 0 := by
  rw [quotient_same_domain,SEAFieldDivisionWork.prime_total]

theorem quotient_rejection (csharp : Bool) (p : Nat) (a b : Jet Int)
    (nonunit : ¬(1 < p ∧ Nat.Coprime (b.1 % (p : Int)).toNat p)) :
    (quotient (arithmetic csharp p) a b).value=none := by
  have notSome : (quotient (arithmetic csharp p) a b).value.isSome ≠ true := by
    intro success
    exact nonunit ((quotient_success_iff csharp p a b).mp success)
  cases found : (quotient (arithmetic csharp p) a b).value
  · rfl
  · simp only [found,Option.isSome_some,ne_eq,not_true_eq_false] at notSome

theorem prime_quotient_derivative (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b result : Jet Int)
    (returned : (quotient (arithmetic csharp p) a b).value=some result) :
    (result.1 : ZMod p)=(a.1 : ZMod p)/(b.1 : ZMod p) ∧
      (result.2 : ZMod p)=
        ((a.2 : ZMod p)*(b.1 : ZMod p)-(a.1 : ZMod p)*(b.2 : ZMod p))/(b.1 : ZMod p)^2 := by
  have meaning := SEATangentSemantics.quotient_cached_meaning (arithmetic csharp p)
    (fun value : Int => (value : ZMod p)) (interprets csharp p) a b result returned
  have value := congrArg SEAFieldJet59.Jet.value meaning
  have tangent := congrArg SEAFieldJet59.Jet.tangent meaning
  have nonzero := (prime_quotient_domain csharp p a b).mp (by rw [returned]; rfl)
  refine ⟨value,?_⟩
  change (result.2 : ZMod p)=_ at tangent ⊢
  rw [tangent]
  field_simp [nonzero]

theorem prime_exponent_derivative (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a result : Jet Int) (n : Nat)
    (returned : (exponent (arithmetic csharp p) a n).value=some result) :
    (result.1 : ZMod p)=(a.1 : ZMod p)^n ∧
      (result.2 : ZMod p)=(n : ZMod p)*(a.1 : ZMod p)^(n-1)*(a.2 : ZMod p) := by
  have meaning := SEATangentSemantics.exponent_meaning (arithmetic csharp p)
    (fun value : Int => (value : ZMod p)) (interprets csharp p) a result n returned
  exact ⟨congrArg SEAFieldJet59.Jet.value meaning,congrArg SEAFieldJet59.Jet.tangent meaning⟩

end Cryptopals.SEAFieldTangentDomain
