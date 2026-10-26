import SchoofDivisionEvenWork
import SchoofDivisionBaseWork

set_option autoImplicit false

/-! The checked tagged even finish: no-y guard, manual monic cubic division,
remainder guard, computed inverse of two on the C# route, and final scale.
All division work includes the computed leading inverse, even for lead one. -/
namespace Cryptopals.SchoofDivisionEvenFinishWork

open SchoofIntBridge SchoofTorsionRing SchoofSignedProductWork SchoofCanonicalCoefficients
open SchoofDivisionPrimitiveWork
open SchoofDivisionTaggedWork hiding cost budget cost_bound products_bounded

theorem inverse_one_value (p : Nat) [Fact (Nat.Prime p)] :
    SchoofReferenceProductWork.inverse p 1 (by exact_mod_cast (one_ne_zero : (1:ZMod p)≠0))=1 := by
  let witness := SchoofReferenceProductWork.inverse p 1
    (by exact_mod_cast (one_ne_zero : (1:ZMod p)≠0))
  have valid := SchoofReferenceProductWork.inverse_canonical p 1
    (by exact_mod_cast (one_ne_zero : (1:ZMod p)≠0))
  have law := SchoofReferenceProductWork.inverse_law p 1
    (by exact_mod_cast (one_ne_zero : (1:ZMod p)≠0))
  have field : (witness : ZMod p)=(1:Int) := by simpa only [Int.cast_one,_root_.one_mul] using law
  have residues := (ZMod.intCast_eq_intCast_iff' witness 1 p).mp field
  rw [cell_reduced p witness valid,
    cell_reduced p 1 ⟨by decide,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩] at residues
  exact residues

theorem inverse_one_computed (p : Nat) [Fact (Nat.Prime p)] :
    manualInverseInt p 1=some 1 := by
  have result := SchoofReferenceProductWork.inverse_computed p 1
    (by exact_mod_cast (one_ne_zero : (1:ZMod p)≠0))
  rwa [inverse_one_value] at result

theorem two_nonzero (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p) : (2:ZMod p)≠0 := by
  intro zero
  have divides := (ZMod.natCast_eq_zero_iff 2 p).mp zero
  have lower := Nat.le_of_dvd (by decide : 0 < 2) divides
  omega

noncomputable def half (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p) : Int :=
  SchoofReferenceProductWork.inverse p 2 (by exact_mod_cast two_nonzero p large)

theorem half_computed (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p) :
    manualInverseInt p 2=some (half p large) :=
  SchoofReferenceProductWork.inverse_computed p 2 (by exact_mod_cast two_nonzero p large)

theorem half_canonical (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p) :
    Cell p (half p large) :=
  SchoofReferenceProductWork.inverse_canonical p 2 (by exact_mod_cast two_nonzero p large)

theorem half_law (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p) :
    (2:ZMod p)*(half p large : ZMod p)=1 := by
  simpa only [half,Int.cast_ofNat] using
    SchoofReferenceProductWork.inverse_law p 2 (by exact_mod_cast two_nonzero p large)

noncomputable def divided (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (input : List Int) :
    List Int×List Int := sourceDivisionResult p [b,a,0] input 1 1 (by simp)

theorem quotient_canonical (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (input : List Int) :
    Canonical p (divided p a b input).1 := by
  have fixed : normalizeFieldArray p (divided p a b input).1=(divided p a b input).1 := by
    change normalizeFieldArray p (normalizeFieldArray p _) = normalizeFieldArray p _
    exact normalizeFieldArray_idempotent p _
  exact SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ fixed

theorem quotient_length (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (input : List Int) :
    (divided p a b input).1.length ≤ input.length-3 := by
  simpa only [divided,List.length_cons,List.length_nil] using
    SchoofPolynomialArrayBounds.quotient_length p [b,a,0] input 1 1 (by simp)

theorem divisor_canonical (p : Nat) (positive : 1 < p) (a b : Int)
    (ha : Cell p a) (hb : Cell p b) : Canonical p ([b,a,0]++[1]) := by
  intro value member
  simp only [List.mem_append,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with (rfl | rfl | rfl) | rfl
  · exact hb
  · exact ha
  · exact ⟨le_refl _,by exact_mod_cast (by omega : 0 < p)⟩
  · exact ⟨by decide,by exact_mod_cast positive⟩

noncomputable def finish (p : Nat) [Fact (Nat.Prime p)] (a b inverseTwo : Int) (numerator : Value) :
    Option Value :=
  if numerator.usesY then none else
    let result := divided p a b numerator.coefficient
    if result.2=[] then some ⟨multiplyIntegerLoopsSkip p result.1 [inverseTwo],true⟩ else none

theorem finish_source (p : Nat) [Fact (Nat.Prime p)] (a b inverseTwo : Int)
    (middle upper inputLeft lower inputRight : Value) :
    SchoofDivisionSteps.evenStep p a b inverseTwo middle upper inputLeft lower inputRight=
      (SchoofDivisionSteps.evenNumerator p [b,a,0,1] middle upper inputLeft lower inputRight).bind
        (finish p a b inverseTwo) := by rfl

noncomputable def cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b inverseTwo : Int) (numerator : Value) : Nat :=
  if numerator.usesY then 128 else
    (if csharp then normalizeCost p [b,a,0,1] else 0)+
      SchoofDivisionWrapperWork.cost p [b,a,0] numerator.coefficient 1 1 (by simp)+
      (if (divided p a b numerator.coefficient).2=[] then
        (if csharp then SchoofModulusConstructionWork.inverseCost p 2 else 0)+
          multiplyCost csharp p (divided p a b numerator.coefficient).1 [inverseTwo]
      else 0)+128

def budget (height limit : Nat) : Nat :=
  normalizeBudget height height 4+SchoofDivisionWrapperWork.budget height height limit 3+
    SchoofModulusConstructionWork.inverseBudget height+multiplyBudget height limit+128

theorem cost_bound (csharp : Bool) (p height limit : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (nonempty : 0 < limit)
    (a b inverseTwo : Int) (numerator : Value)
    (ha : Cell p a) (hb : Cell p b) (halfValid : Cell p inverseTwo)
    (bounded : BoundedValue height limit numerator) :
    cost csharp p a b inverseTwo numerator ≤ budget height limit := by
  have positive : 0 < p := (Fact.out : Nat.Prime p).pos
  have aBits := Nat.size_le.mpr ((cell_nat_abs p a ha).trans within)
  have bBits := Nat.size_le.mpr ((cell_nat_abs p b hb).trans within)
  have hBits := Nat.size_le.mpr ((cell_nat_abs p inverseTwo halfValid).trans within)
  have zero : (0:Int).natAbs.size ≤ height := by simp
  have constants := SchoofDivisionBaseWork.scalar_bits p height large within
  have raw : Bounded height 4 [b,a,0,1] := by
    refine ⟨by simp,?_⟩
    intro value member
    simp only [List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl | rfl | rfl | rfl <;> omega
  have normalization := normalize_cost_bound p height height 4 within _ raw
  have division := SchoofDivisionWrapperWork.cost_bound p height height within [b,a,0] numerator.coefficient 1 1
    (by simp) bounded.2 (divisor_canonical p (by omega) a b ha hb)
    ⟨by decide,by exact_mod_cast (by omega : 1 < p)⟩
  change SchoofDivisionWrapperWork.cost p [b,a,0] numerator.coefficient 1 1 (by simp) ≤
    SchoofDivisionWrapperWork.budget height height numerator.coefficient.length 3 at division
  have monotone := SchoofReferenceProductWork.division_budget_count_monotone height height 3
    numerator.coefficient.length limit bounded.1
  have qCanonical := quotient_canonical p a b numerator.coefficient
  have qLength := quotient_length p a b numerator.coefficient
  have inputLength := bounded.1
  have qBound := canonical_bounded p height limit within _ qCanonical (by omega)
  have scalar : Bounded height limit [inverseTwo] := by
    refine ⟨by simp; omega,?_⟩
    intro value member
    have same := List.mem_singleton.mp member
    rw [same]
    exact hBits
  have multiply := multiply_cost_bound csharp p height limit within _ _ qBound scalar
  have inverse := SchoofModulusConstructionWork.inverse_cost_bound p height positive within 2 constants.2.1
  unfold cost budget
  by_cases y : numerator.usesY
  · rw [ite_eq_left y]
    omega
  · rw [ite_eq_right y]
    by_cases remainder : (divided p a b numerator.coefficient).2=[]
    · rw [ite_eq_left remainder]
      cases csharp <;> (try simp only [Bool.false_eq_true,↓reduceIte]) <;> omega
    · rw [ite_eq_right remainder]
      cases csharp <;> (try simp only [Bool.false_eq_true,↓reduceIte]) <;> omega

theorem returned_bounded (p height limit : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (a b inverseTwo : Int) (numerator answer : Value)
    (bounded : numerator.coefficient.length ≤ limit)
    (returned : finish p a b inverseTwo numerator=some answer) :
    BoundedValue height limit answer := by
  have positive := (Fact.out : Nat.Prime p).pos
  have qLength := quotient_length p a b numerator.coefficient
  have length := SchoofPolynomialArrayBounds.product_length p
    (divided p a b numerator.coefficient).1 [inverseTwo]
  rw [← multiplyIntegerLoopsSkip_eq] at length
  have actualLength : (multiplyIntegerLoopsSkip p (divided p a b numerator.coefficient).1 [inverseTwo]).length ≤ limit := by
    simp only [List.length_singleton] at length
    split at length <;> omega
  have actual := canonical_bounded p height limit within _
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (product_canonical p _ _)) actualLength
  unfold finish at returned
  split at returned
  · cases returned
  · dsimp only at returned
    split at returned
    · cases Option.some.inj returned
      exact actual
    · cases returned

theorem literal_cubic_bounded (p height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (a b : Int) (ha : Cell p a) (hb : Cell p b) :
    Bounded height 4 [b,a,0,1] := by
  have valid := divisor_canonical p (Fact.out : Nat.Prime p).one_lt a b ha hb
  exact canonical_bounded p height 4 within _ valid (by simp)

noncomputable def fullCost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b inverseTwo : Int) (middle upper inputLeft lower inputRight : Value) : Nat :=
  SchoofDivisionEvenWork.cost csharp p [b,a,0,1] middle upper inputLeft lower inputRight+
    match SchoofDivisionSteps.evenNumerator p [b,a,0,1] middle upper inputLeft lower inputRight with
    | none => 0
    | some numerator => cost csharp p a b inverseTwo numerator

def fullBudget (height inputWidth : Nat) : Nat :=
  SchoofDivisionEvenWork.budget height inputWidth+budget height (SchoofDivisionEvenWork.width inputWidth)

theorem full_cost_bound (csharp : Bool) (p height inputWidth : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (a b inverseTwo : Int)
    (ha : Cell p a) (hb : Cell p b) (halfValid : Cell p inverseTwo)
    (middle upper inputLeft lower inputRight : Value)
    (hm : BoundedValue height inputWidth middle) (hu : BoundedValue height inputWidth upper)
    (hl : BoundedValue height inputWidth inputLeft) (hlo : BoundedValue height inputWidth lower)
    (hr : BoundedValue height inputWidth inputRight) :
    fullCost csharp p a b inverseTwo middle upper inputLeft lower inputRight ≤ fullBudget height inputWidth := by
  have positive := (Fact.out : Nat.Prime p).pos
  have hf := literal_cubic_bounded p height within a b ha hb
  have first := SchoofDivisionEvenWork.cost_bound csharp p height inputWidth positive within
    [b,a,0,1] middle upper inputLeft lower inputRight hf hm hu hl hlo hr
  have widthPositive : 0 < SchoofDivisionEvenWork.width inputWidth := by
    unfold SchoofDivisionEvenWork.width
    omega
  unfold fullCost fullBudget
  cases observed : SchoofDivisionSteps.evenNumerator p [b,a,0,1] middle upper inputLeft lower inputRight with
  | none => exact Nat.add_le_add first (Nat.zero_le _)
  | some numerator =>
      have valueBound := SchoofDivisionEvenWork.returned_bounded p height inputWidth positive within
        [b,a,0,1] middle upper inputLeft lower inputRight numerator hf.1 hm.1 hu.1 hl.1 hlo.1 hr.1 observed
      exact Nat.add_le_add first
        (cost_bound csharp p height _ large within widthPositive a b inverseTwo numerator ha hb halfValid valueBound)

def inputCost (p : Nat) (a b : Int) : Nat :=
  SchoofSchoolbookWork.charge a p+SchoofSchoolbookWork.charge b p+6

theorem input_cost_bound (p inputHeight height : Nat) (within : p < 2^height)
    (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    inputCost p a b ≤ 2*(inputHeight+height+1)^2+6 := by
  have first := SchoofSubtractionRowWork.charge_of_sizes a p inputHeight height ha (Nat.size_le.mpr within)
  have second := SchoofSubtractionRowWork.charge_of_sizes b p inputHeight height hb (Nat.size_le.mpr within)
  unfold inputCost
  omega

theorem input_cells (p : Nat) (positive : 0 < p) (a b : Int) :
    Cell p (a%(p:Int)) ∧ Cell p (b%(p:Int)) :=
  ⟨modulo_cell p positive a,modulo_cell p positive b⟩

end Cryptopals.SchoofDivisionEvenFinishWork
