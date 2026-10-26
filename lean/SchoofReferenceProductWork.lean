import SchoofCachedPowerWork

set_option autoImplicit false

/-! The standalone normalized-product/long-division route, including a
computed manual leading inverse on every multiplication. The divisor may
be any canonical nonzero polynomial, not only a monic torsion modulus. -/
namespace Cryptopals.SchoofReferenceProductWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofPolynomialArithmeticWork

noncomputable def inverse (p : Nat) [Fact (Nat.Prime p)] (lead : Int) (nonzero : (lead : ZMod p)≠0) : Int :=
  (manualInverseInt_correct p lead nonzero).choose

theorem inverse_computed (p : Nat) [Fact (Nat.Prime p)] (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    manualInverseInt p lead=some (inverse p lead nonzero) :=
  (manualInverseInt_correct p lead nonzero).choose_spec.1

theorem inverse_law (p : Nat) [Fact (Nat.Prime p)] (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    (lead : ZMod p)*(inverse p lead nonzero : Int)=1 :=
  (manualInverseInt_correct p lead nonzero).choose_spec.2

theorem inverse_canonical (p : Nat) [Fact (Nat.Prime p)] (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    Cell p (inverse p lead nonzero) :=
  SchoofDivisionWrapperWork.manual_inverse_canonical p (Fact.out : Nat.Prime p).pos lead _ (inverse_computed p lead nonzero)

noncomputable def divide (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) : List Int × List Int :=
  SchoofDivisionWrapperWork.result p initial input lead (inverse p lead nonzero) (inverse_law p lead nonzero)

theorem division_source (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    divide p initial input lead nonzero=
      sourceDivisionResult p initial input lead (inverse p lead nonzero) (inverse_law p lead nonzero) :=
  SchoofDivisionWrapperWork.result_exact p initial input lead _ _

theorem remainder_canonical (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    normalizeFieldArray p (divide p initial input lead nonzero).2=(divide p initial input lead nonzero).2 := by
  rw [division_source]
  exact sourceDivisionResult_remainder_canonical p initial input lead _ _

theorem remainder_length (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    (divide p initial input lead nonzero).2.length ≤ initial.length := by
  have actual := (sourceDivisionResult_certificate p initial input lead (inverse p lead nonzero) (inverse_law p lead nonzero)).2
  rw [← division_source] at actual
  simp only [List.length_append,List.length_singleton] at actual
  omega

theorem remainder_polynomial (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) :
    denote p (divide p initial input lead nonzero).2=denote p input % denote p (initial++[lead]) := by
  rw [division_source]
  exact sourceDivisionResult_polynomial_mod p initial input lead _ _

noncomputable def step (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (left right : List Int) (_state : Unit) :
    SchoofBinaryPowerWork.Step (List Int) Unit :=
  let input := SchoofNewtonCanonicalStep.product true p left right
  ⟨(divide p initial input lead nonzero).2,(),
    SchoofKaratsubaBitBudget.normalizedCost (!csharp) p left right+
      SchoofDivisionWrapperWork.cost p initial input lead (inverse p lead nonzero) (inverse_law p lead nonzero)+2⟩

theorem value_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (left right : List Int) (state : Unit) :
    normalizeFieldArray p (step csharp p initial lead nonzero left right state).value=
      (step csharp p initial lead nonzero left right state).value :=
  remainder_canonical p initial _ lead nonzero

theorem value_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (left right : List Int) (state : Unit) :
    (step csharp p initial lead nonzero left right state).value.length ≤ initial.length :=
  remainder_length p initial _ lead nonzero

theorem value_bounded (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial : List Int) (degreeBound : initial.length ≤ width)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (left right : List Int) (state : Unit) :
    Bounded height width (step csharp p initial lead nonzero left right state).value :=
  canonical_bounded p height width within _
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _
      (value_canonical csharp p initial lead nonzero left right state))
    ((value_length csharp p initial lead nonzero left right state).trans degreeBound)

theorem value_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (left right : List Int) (state : Unit) :
    denote p (step csharp p initial lead nonzero left right state).value=
      (denote p left*denote p right) % denote p (initial++[lead]) := by
  change denote p (divide p initial (SchoofNewtonCanonicalStep.product true p left right) lead nonzero).2=_
  rw [remainder_polynomial,SchoofNewtonCanonicalStep.product_denotation]

theorem division_budget_count_monotone (height inputHeight degree small large : Nat) (within : small ≤ large) :
    SchoofDivisionWrapperWork.budget height inputHeight small degree ≤
      SchoofDivisionWrapperWork.budget height inputHeight large degree := by
  unfold SchoofDivisionWrapperWork.budget
  gcongr

def budget (height degree width : Nat) : Nat :=
  multiplicationBudget height width+SchoofDivisionWrapperWork.budget height height (2*width) degree+2

theorem cost_bound (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (valid : Canonical p (initial++[lead])) (left right : List Int) (state : Unit)
    (hl : Bounded height width left) (hr : Bounded height width right) :
    (step csharp p initial lead nonzero left right state).cost ≤ budget height initial.length width := by
  let input := SchoofNewtonCanonicalStep.product true p left right
  have multiply := normalized_cost_bound (!csharp) p height width within left right hl hr
  have normalized : Canonical p input := normalized_canonical p (Fact.out : Nat.Prime p).pos _
  have inputLength : input.length ≤ 2*width := by
    have actual := product_length_bound true p left right
    have l := hl.1
    have r := hr.1
    dsimp only [input]
    omega
  have divisionWork := SchoofDivisionWrapperWork.cost_bound p height height within initial input lead
    (inverse p lead nonzero) (inverse_law p lead nonzero)
    (fun value member => Nat.size_le.mpr ((cell_nat_abs p value (normalized value member)).trans within))
    valid (inverse_canonical p lead nonzero)
  have enlarged := division_budget_count_monotone height height initial.length input.length (2*width) inputLength
  change SchoofKaratsubaBitBudget.normalizedCost (!csharp) p left right+
    SchoofDivisionWrapperWork.cost p initial input lead (inverse p lead nonzero) (inverse_law p lead nonzero)+2 ≤ _
  unfold budget
  omega

theorem step_closed (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial : List Int) (degreeBound : initial.length ≤ width)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (valid : Canonical p (initial++[lead]))
    (left right : List Int) (state : Unit) (hl : Bounded height width left) (hr : Bounded height width right) (_stateValid : True) :
    Bounded height width (step csharp p initial lead nonzero left right state).value ∧
      True ∧ (step csharp p initial lead nonzero left right state).cost ≤ budget height initial.length width :=
  ⟨value_bounded csharp p height width within initial degreeBound lead nonzero left right state,trivial,
    cost_bound csharp p height width within initial lead nonzero valid left right state hl hr⟩

noncomputable def residue (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead : Int) (values : List Int) :
    AdjoinRoot (denote p (initial++[lead])) := AdjoinRoot.mk _ (denote p values)

theorem step_residue (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (left right : List Int) (state : Unit) :
    residue p initial lead (step csharp p initial lead nonzero left right state).value=
      residue p initial lead left*residue p initial lead right := by
  let input := SchoofNewtonCanonicalStep.product true p left right
  have reconstruction := (sourceDivisionResult_certificate p initial input lead (inverse p lead nonzero) (inverse_law p lead nonzero)).1
  rw [← division_source] at reconstruction
  change denote p (divide p initial input lead nonzero).2+
    denote p (initial++[lead])*denote p (divide p initial input lead nonzero).1=denote p input at reconstruction
  rw [SchoofNewtonCanonicalStep.product_denotation] at reconstruction
  unfold residue
  rw [← map_mul]
  apply AdjoinRoot.mk_eq_mk.mpr
  change denote p (initial++[lead]) ∣ denote p (divide p initial input lead nonzero).2-denote p left*denote p right
  refine ⟨-denote p (divide p initial input lead nonzero).1,?_⟩
  linear_combination reconstruction

end Cryptopals.SchoofReferenceProductWork
