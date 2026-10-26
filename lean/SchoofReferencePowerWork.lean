import SchoofReferenceProductWork

set_option autoImplicit false

/-! Exact standalone polynomial powers through normalized multiplication
and manual long division, including nonmonic/constant canonical moduli,
raw signed bases, final squares and every scalar inverse call. -/
namespace Cryptopals.SchoofReferencePowerWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofReferenceProductWork SchoofSchoolbookWork

noncomputable def power (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int) :
    SchoofBinaryPowerWork.Report (List Int) Unit :=
  SchoofBinaryPowerWork.loop (step csharp p initial lead nonzero) exponent [1] value ()

theorem zero_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (value : List Int) :
    power csharp p initial lead nonzero 0 value=⟨[1],value,(),0,0,1⟩ :=
  SchoofBinaryPowerWork.zero_exact _ _ _ _

theorem rounds_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int) :
    (power csharp p initial lead nonzero exponent value).rounds=exponent.size :=
  SchoofBinaryPowerWork.rounds_exact _ _ _ _ _

theorem calls_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int) :
    (power csharp p initial lead nonzero exponent value).calls=exponent.size+SchoofBinaryPowerWork.ones exponent :=
  SchoofBinaryPowerWork.calls_exact _ _ _ _ _

noncomputable def manual (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (left right : List Int) : List Int :=
  (step false p initial lead nonzero left right ()).value

theorem erases (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int) :
    (power csharp p initial lead nonzero exponent value).value=
      SchoofSourceBinaryPower.loop (manual p initial lead nonzero) exponent [1] value := by
  apply SchoofBinaryPowerWork.erases (step csharp p initial lead nonzero) (manual p initial lead nonzero)
    (fun _ => True) (by intros; trivial) _ exponent [1] value () trivial
  intro left right state _
  rfl

theorem policies_agree (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int)
    (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int) :
    (power false p initial lead nonzero exponent value).value=
      (power true p initial lead nonzero exponent value).value := by
  rw [erases,erases]

theorem residue_power (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int) :
    residue p initial lead (power csharp p initial lead nonzero exponent value).value=
      (residue p initial lead value)^exponent := by
  rw [erases]
  have multiply : ∀ left right, residue p initial lead (manual p initial lead nonzero left right)=
      residue p initial lead left*residue p initial lead right :=
    fun left right => step_residue false p initial lead nonzero left right ()
  rw [SchoofSourceBinaryPower.loop_meaning (manual p initial lead nonzero) (residue p initial lead) multiply]
  have one : residue p initial lead [1]=1 := by
    unfold residue denote
    simp only [castCoefficients,Int.cast_one,fromCoefficients_cons,fromCoefficients_empty,mul_zero,add_zero,map_one]
  rw [one,_root_.one_mul]

theorem polynomial_mod_power (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int) :
    denote p (power csharp p initial lead nonzero exponent value).value % denote p (initial++[lead])=
      (denote p value)^exponent % denote p (initial++[lead]) := by
  have equation := residue_power csharp p initial lead nonzero exponent value
  unfold residue at equation
  rw [← map_pow] at equation
  exact Polynomial.mod_eq_of_dvd_sub (AdjoinRoot.mk_eq_mk.mp equation)

theorem value_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int) :
    normalizeFieldArray p (power csharp p initial lead nonzero exponent value).value=
      (power csharp p initial lead nonzero exponent value).value :=
  SchoofBinaryPowerWork.accumulator_property (step csharp p initial lead nonzero)
    (fun values => normalizeFieldArray p values=values)
    (fun left right state => value_canonical csharp p initial lead nonzero left right state)
    exponent [1] value () (SchoofCachedPowerWork.one_normalized p)

theorem value_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int)
    (positive : 0 < exponent ∨ 0 < initial.length) :
    (power csharp p initial lead nonzero exponent value).value.length ≤ initial.length := by
  rcases positive with exp | degree
  · exact SchoofBinaryPowerWork.positive_result_property (step csharp p initial lead nonzero)
      (fun values => values.length ≤ initial.length)
      (fun left right state => SchoofReferenceProductWork.value_length csharp p initial lead nonzero left right state)
      exponent exp [1] value ()
  · exact SchoofBinaryPowerWork.accumulator_property (step csharp p initial lead nonzero)
      (fun values => values.length ≤ initial.length)
      (fun left right state => SchoofReferenceProductWork.value_length csharp p initial lead nonzero left right state)
      exponent [1] value () (by simp only [List.length_singleton]; omega)

theorem small_fixed (p : Nat) [Fact (Nat.Prime p)] (initial values : List Int) (lead : Int)
    (nonzero : (lead : ZMod p)≠0) (length : values.length ≤ initial.length) :
    denote p values % denote p (initial++[lead])=denote p values := by
  have top : (denote p (initial++[lead])).coeff initial.length=(lead : ZMod p) := by
    unfold denote
    rw [fromCoefficients_coeff_in_range _ _ (by simp [castCoefficients_length])]
    simp [castCoefficients_append,castCoefficients_length,castCoefficients]
  have high : (initial.length : WithBot Nat) ≤ (denote p (initial++[lead])).degree :=
    le_degree_of_ne_zero (by rw [top]; exact nonzero)
  have low : (denote p values).degree < (initial.length : WithBot Nat) := by
    apply (Polynomial.degree_lt_iff_coeff_zero _ _).mpr
    intro index above
    exact fromCoefficients_coeff_outside _ index (by rw [castCoefficients_length]; omega)
  have nonzeroPoly : denote p (initial++[lead])≠0 := by
    intro zero
    have coefficient := congrArg (fun poly : Polynomial (ZMod p) => poly.coeff initial.length) zero
    rw [top,Polynomial.coeff_zero] at coefficient
    exact nonzero coefficient
  exact (Polynomial.mod_eq_self_iff nonzeroPoly).mpr (low.trans_le high)

theorem canonical_remainder (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int)
    (positive : 0 < exponent ∨ 0 < initial.length) :
    denote p (power csharp p initial lead nonzero exponent value).value=
      (denote p value)^exponent % denote p (initial++[lead]) := by
  have actual := polynomial_mod_power csharp p initial lead nonzero exponent value
  rw [small_fixed p initial _ lead nonzero (value_length csharp p initial lead nonzero exponent value positive)] at actual
  exact actual

theorem bounded_cost (csharp : Bool) (p height width exponentBits : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial : List Int) (degreeBound : initial.length ≤ width) (widthPositive : 0 < width)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (valid : Canonical p (initial++[lead]))
    (exponent : Nat) (exponentBound : exponent.size ≤ exponentBits) (value : List Int) (valueBound : Bounded height width value) :
    let final := power csharp p initial lead nonzero exponent value
    Bounded height width final.value ∧ Bounded height width final.base ∧ True ∧
      final.cost ≤ exponent.size*(2*SchoofReferenceProductWork.budget height initial.length width+
        SchoofBinaryPowerWork.bitBudget exponentBits)+1 :=
  SchoofBinaryPowerWork.bounded_cost (step csharp p initial lead nonzero) (Bounded height width) (fun _ => True)
    (SchoofReferenceProductWork.budget height initial.length width) exponentBits
    (step_closed csharp p height width within initial degreeBound lead nonzero valid)
    exponent exponentBound [1] value () (SchoofCachedPowerWork.seed_bounded p height width
      (Fact.out : Nat.Prime p).one_lt within widthPositive) valueBound trivial

noncomputable def cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (exponent : Nat) (value : List Int) : Nat :=
  (power csharp p initial lead nonzero exponent value).cost+charge exponent 0+2

def budget (height degree width exponentBits : Nat) : Nat :=
  exponentBits*(2*SchoofReferenceProductWork.budget height degree width+
    SchoofBinaryPowerWork.bitBudget exponentBits)+(exponentBits+1)^2+3

theorem cost_bound (csharp : Bool) (p height width exponentBits : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial : List Int) (degreeBound : initial.length ≤ width) (widthPositive : 0 < width)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (valid : Canonical p (initial++[lead]))
    (exponent : Nat) (exponentBound : exponent.size ≤ exponentBits) (value : List Int) (valueBound : Bounded height width value) :
    cost csharp p initial lead nonzero exponent value ≤ budget height initial.length width exponentBits := by
  have loopWork := (bounded_cost csharp p height width exponentBits within initial degreeBound widthPositive
    lead nonzero valid exponent exponentBound value valueBound).2.2.2
  have scaled := Nat.mul_le_mul_right (2*SchoofReferenceProductWork.budget height initial.length width+
    SchoofBinaryPowerWork.bitBudget exponentBits) exponentBound
  have argument := SchoofSubtractionRowWork.charge_of_sizes (exponent:Int) 0 exponentBits 0 exponentBound (by decide)
  simp only [Nat.add_zero] at argument
  unfold cost budget
  omega

end Cryptopals.SchoofReferencePowerWork
