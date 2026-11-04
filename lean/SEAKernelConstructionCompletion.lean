import SEAKernelConstructionMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Exact completion of the complete constructor, including the manual
header and both actual checked coefficient calls. The earlier coefficient
guard is strictly stronger than the logarithm/exponential guard. -/
namespace Cryptopals.SEAKernelConstructionCompletion

open SEAKernelConstructionPrograms SEAKernelConstructionMeaning

attribute [local irreducible] SEAKernelCoefficientInputs.compute SEAKernelSeriesCompose.compute
attribute [local irreducible] afterCoefficients afterSeries SEAKernelHeaderWork.compute

theorem body_witness (csharp : Bool) (p ell d : Nat) (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (body csharp p ell d a b targetA targetB coordinateSum).value=some answer) :
    ∃ source target,
      (SEAKernelCoefficientInputs.compute csharp p d a b).value=some source ∧
      (SEAKernelCoefficientInputs.compute csharp p d targetA targetB).value=some target ∧
      (afterCoefficients csharp p ell d coordinateSum source target).value=some answer := by
  obtain ⟨source,first,later⟩ := SEAWorkResult.returned_bind _ _ answer returned
  obtain ⟨target,second,last⟩ := SEAWorkResult.returned_bind _ _ answer later
  exact ⟨source,target,first,second,last⟩

theorem body_returns (csharp : Bool) (p ell d : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (positive : 1 ≤ d) (level : d ≤ ell) (bound : 2*d+1<p) (a b targetA targetB coordinateSum : Int) :
    ∃ answer, (body csharp p ell d a b targetA targetB coordinateSum).value=some answer := by
  obtain ⟨source,first⟩ := (SEAKernelCoefficientInputs.return_iff_characteristic csharp p d field positive a b).mpr bound
  obtain ⟨target,second⟩ := (SEAKernelCoefficientInputs.return_iff_characteristic csharp p d field positive targetA targetB).mpr bound
  have sourceValid : SEAKernelCoefficientInputs.Valid p d source :=
    ⟨SEAKernelCoefficientInputs.returned_length csharp p d positive a b source first,
      SEAKernelCoefficientInputs.returned_canonical csharp p d a b source first⟩
  have targetValid : SEAKernelCoefficientInputs.Valid p d target :=
    ⟨SEAKernelCoefficientInputs.returned_length csharp p d positive targetA targetB target second,
      SEAKernelCoefficientInputs.returned_canonical csharp p d targetA targetB target second⟩
  obtain ⟨answer,last⟩ := after_coefficients_returns csharp p ell d field positive level (by omega)
    coordinateSum source target sourceValid targetValid
  refine ⟨answer,?_⟩
  rw [body,SEAWorkResult.bind_success _ _ source first]
  change (SEAWorkResult.bind _ _).value=some answer
  rw [SEAWorkResult.bind_success _ _ target second]
  exact last

theorem body_return_iff_characteristic (csharp : Bool) (p ell d : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (positive : 1 ≤ d) (level : d ≤ ell) (a b targetA targetB coordinateSum : Int) :
    (∃ answer, (body csharp p ell d a b targetA targetB coordinateSum).value=some answer) ↔ 2*d+1<p := by
  constructor
  · rintro ⟨answer,returned⟩
    obtain ⟨source,_,first,_,_⟩ := body_witness csharp p ell d a b targetA targetB coordinateSum answer returned
    exact (SEAKernelCoefficientInputs.return_iff_characteristic csharp p d field positive a b).mp ⟨source,first⟩
  · exact fun bound => body_returns csharp p ell d field positive level bound a b targetA targetB coordinateSum

theorem header_returns (csharp : Bool) (p ell : Nat) :
    (header csharp p ell).value=some () ↔ (SEAKernelHeaderWork.compute csharp p ell).accepted=true := by
  simp only [header]
  split <;> simp_all

theorem returned_body (csharp : Bool) (p ell : Nat) (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) :
    (SEAKernelHeaderWork.compute csharp p ell).accepted=true ∧
      (body csharp p ell (degree ell) a b targetA targetB coordinateSum).value=some answer := by
  obtain ⟨token,first,last⟩ := SEAWorkResult.returned_bind _ _ answer returned
  cases token
  exact ⟨(header_returns csharp p ell).mp first,last⟩

theorem return_iff_characteristic (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (level : 3 ≤ ell) (prime : ell.Prime) (odd : ell%2=1) (a b targetA targetB coordinateSum : Int) :
    (∃ answer, (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) ↔ ell<p := by
  have positive := SEACoefficientIndices.degree_positive ell level
  have split := SEACoefficientIndices.degree_split ell odd
  have within : degree ell ≤ ell := by unfold degree SEACoefficientIndices.degree; omega
  constructor
  · rintro ⟨answer,returned⟩
    have done := returned_body csharp p ell a b targetA targetB coordinateSum answer returned
    have bound := (body_return_iff_characteristic csharp p ell (degree ell) field positive within a b targetA targetB coordinateSum).mp ⟨answer,done.2⟩
    change 2*SEACoefficientIndices.degree ell+1<p at bound
    omega
  · intro bound
    have accepted := SEAKernelHeaderWork.accepts_valid csharp p ell field level prime (by omega)
    obtain ⟨answer,last⟩ := body_returns csharp p ell (degree ell) field positive within
      (by change 2*SEACoefficientIndices.degree ell+1<p; omega)
      a b targetA targetB coordinateSum
    refine ⟨answer,?_⟩
    rw [compute,SEAWorkResult.bind_success _ _ () ((header_returns csharp p ell).mpr accepted)]
    exact last

theorem crossed_characteristic_rejects (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (level : 3 ≤ ell) (prime : ell.Prime) (odd : ell%2=1) (crossed : p ≤ ell) (a b targetA targetB coordinateSum : Int) :
    (compute csharp p ell a b targetA targetB coordinateSum).value=none := by
  cases found : (compute csharp p ell a b targetA targetB coordinateSum).value with
  | none => rfl
  | some answer =>
    have bound := (return_iff_characteristic csharp p ell field level prime odd a b targetA targetB coordinateSum).mp ⟨answer,found⟩
    omega

end Cryptopals.SEAKernelConstructionCompletion
