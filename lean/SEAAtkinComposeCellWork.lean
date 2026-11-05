import SEAQuotientSumWork
import SEAQuotientConstructionWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual two Horner-cell schedules. C# normalizes its convolution,
normalizes Add and divides once. Python reduces twice, retaining the
same Newton reciprocal state between both operations and later cells. -/
namespace Cryptopals.SEAAtkinComposeCellWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofModularProductWork SchoofPolynomialArithmeticWork

noncomputable def csharp (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int)
    (coefficient : Int) (cache : Cache) : SchoofBinaryPowerWork.Step (List Int) Cache :=
  let product := SchoofNewtonCanonicalStep.product true p accumulator value
  let sum := SchoofModularSumWork.input true p product [coefficient]
  let reduced := SEAQuotientReductionWork.execute true p initial sum cache
  ⟨reduced.value,reduced.state,SchoofNewtonStepWork.productCost true p accumulator value+
    SchoofModularSumWork.preparationCost true p product [coefficient]+reduced.cost+
      SchoofSchoolbookWork.charge coefficient 0+6⟩

noncomputable def python (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int)
    (coefficient : Int) (cache : Cache) : SchoofBinaryPowerWork.Step (List Int) Cache :=
  let product := SchoofModularProductWork.step false p initial accumulator value cache
  let sum := SchoofModularSumWork.step false p initial product.value [coefficient] product.state
  ⟨sum.value,sum.state,product.cost+sum.cost+SchoofSchoolbookWork.charge coefficient 0+6⟩

noncomputable def step (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int)
    (coefficient : Int) (cache : Cache) : SchoofBinaryPowerWork.Step (List Int) Cache :=
  if host then csharp p initial accumulator value coefficient cache else python p initial accumulator value coefficient cache

def csharpBudget (height degree width : Nat) : Nat :=
  multiplicationBudget height width+SchoofModularSumWork.preparationBudget height (2*width)+
    SEAQuotientReductionWork.budget true height (height+1) (2*width) degree (2*width)+(2*height+1)^2+6

def pythonBudget (height degree width : Nat) : Nat :=
  SchoofModularProductWork.budget height degree width+SchoofModularSumWork.budget height degree width+(2*height+1)^2+6

def budget (host : Bool) (height degree width : Nat) : Nat :=
  if host then csharpBudget height degree width else pythonBudget height degree width

theorem constant_bound (height width : Nat) (positive : 0<width) (coefficient : Int) (bits : coefficient.natAbs.size≤height) :
    Bounded height width [coefficient] := by
  refine ⟨by simp only [List.length_singleton]; omega,?_⟩
  intro cell member
  simpa only [List.mem_singleton.mp member] using bits

theorem csharp_product_bound (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (accumulator value : List Int) (ha : Bounded height width accumulator) (hv : Bounded height width value) :
    Bounded height (2*width) (SchoofNewtonCanonicalStep.product true p accumulator value) := by
  apply canonical_bounded p height (2*width) within
  · exact SchoofCanonicalCoefficients.normalized_canonical p (Fact.out : Nat.Prime p).pos _
  · have length := product_length_bound true p accumulator value
    have a := ha.1
    have b := hv.1
    omega

theorem csharp_retains_cache (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int)
    (coefficient : Int) (cache : Cache) : (csharp p initial accumulator value coefficient cache).state=cache := rfl

theorem csharp_cost (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial accumulator value : List Int) (valid : Canonical p initial) (degree : initial.length≤width) (positive : 0<width)
    (coefficient : Int) (ha : Bounded height width accumulator) (hv : Bounded height width value)
    (bits : coefficient.natAbs.size≤height) (cache : Cache) (cacheValid : StateBound p width cache) :
    (csharp p initial accumulator value coefficient cache).cost≤csharpBudget height initial.length width := by
  let product := SchoofNewtonCanonicalStep.product true p accumulator value
  let sum := SchoofModularSumWork.input true p product [coefficient]
  have multiplied := product_cost_bound true p height width within accumulator value ha hv
  have productBound : Bounded height (2*width) product := csharp_product_bound p height width within accumulator value ha hv
  have coefficientBound := constant_bound height (2*width) (by omega) coefficient bits
  have added := SchoofModularSumWork.preparation_cost_bound true p height (2*width) within product [coefficient] productBound coefficientBound
  have sumLength : sum.length≤2*width := (SchoofModularSumWork.input_length true p product [coefficient]).trans (by
    have a := productBound.1; have b := coefficientBound.1; omega)
  have reduced := SEAQuotientReductionWork.complete_cost true p height (height+1) (2*width) within initial sum cache valid cacheValid.1
    (by omega) sumLength cacheValid.2
    (SchoofModularSumWork.input_bits true p height (2*width) (Fact.out : Nat.Prime p).pos within product [coefficient] productBound coefficientBound)
  have enlarged := SEAQuotientReductionWork.budget_count_mono true height (height+1) initial.length (2*width) sum.length (2*width) sumLength
  have copied : SchoofSchoolbookWork.charge coefficient 0≤(2*height+1)^2 := by
    simpa only [two_mul] using SchoofSubtractionRowWork.charge_of_sizes coefficient 0 height height bits (by simp)
  change SchoofNewtonStepWork.productCost true p accumulator value+
    SchoofModularSumWork.preparationCost true p product [coefficient]+
      (SEAQuotientReductionWork.execute true p initial sum cache).cost+SchoofSchoolbookWork.charge coefficient 0+6≤_
  unfold csharpBudget
  omega

theorem python_closed (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial accumulator value : List Int) (valid : Canonical p initial) (degree : initial.length≤width) (positive : 0<width)
    (coefficient : Int) (ha : Bounded height width accumulator) (hv : Bounded height width value)
    (bits : coefficient.natAbs.size≤height) (cache : Cache) (cacheValid : StateBound p width cache) :
    Bounded height width (python p initial accumulator value coefficient cache).value ∧
      StateBound p width (python p initial accumulator value coefficient cache).state ∧
        (python p initial accumulator value coefficient cache).cost≤pythonBudget height initial.length width := by
  let product := SchoofModularProductWork.step false p initial accumulator value cache
  have first := SchoofModularProductWork.step_closed false p height width (Fact.out : Nat.Prime p).one_lt within initial valid degree positive
    accumulator value cache ha hv cacheValid
  have firstCost : product.cost≤SchoofModularProductWork.budget height initial.length width := first.2.2
  have second := SchoofModularSumWork.step_closed false p height width (Fact.out : Nat.Prime p).one_lt within initial valid degree positive
    product.value [coefficient] product.state first.1 (constant_bound height width positive coefficient bits) first.2.1
  refine ⟨second.1,second.2.1,?_⟩
  have copied : SchoofSchoolbookWork.charge coefficient 0≤(2*height+1)^2 := by
    simpa only [two_mul] using SchoofSubtractionRowWork.charge_of_sizes coefficient 0 height height bits (by simp)
  change product.cost+(SchoofModularSumWork.step false p initial product.value [coefficient] product.state).cost+
    SchoofSchoolbookWork.charge coefficient 0+6≤_
  unfold pythonBudget
  omega

theorem value_bounded (host : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial accumulator value : List Int) (degree : initial.length≤width) (coefficient : Int) (cache : Cache) :
    Bounded height width (step host p initial accumulator value coefficient cache).value := by
  cases host
  · exact SchoofModularSumWork.value_bounded false p height width (Fact.out : Nat.Prime p).pos within initial _ _ degree _
  · exact SEAQuotientReductionWork.value_bounded true p height width within initial _ cache degree

theorem value_normalized (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int)
    (coefficient : Int) (cache : Cache) :
    normalizeFieldArray p (step host p initial accumulator value coefficient cache).value=(step host p initial accumulator value coefficient cache).value := by
  cases host
  · exact SchoofModularSumWork.value_canonical false p (Fact.out : Nat.Prime p).pos initial _ _ _
  · exact SEAQuotientReductionWork.value_normalized true p initial _ cache

theorem value_length (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int)
    (coefficient : Int) (cache : Cache) : (step host p initial accumulator value coefficient cache).value.length ≤ initial.length := by
  cases host
  · exact SchoofModularSumWork.value_length false p initial _ _ _
  · exact SEAQuotientReductionWork.value_length true p initial _ cache

theorem step_closed (host : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial accumulator value : List Int) (valid : Canonical p initial) (degree : initial.length≤width) (positive : 0<width)
    (coefficient : Int) (ha : Bounded height width accumulator) (hv : Bounded height width value)
    (bits : coefficient.natAbs.size≤height) (cache : Cache) (cacheValid : StateBound p width cache) :
    Bounded height width (step host p initial accumulator value coefficient cache).value ∧
      StateBound p width (step host p initial accumulator value coefficient cache).state ∧
        (step host p initial accumulator value coefficient cache).cost≤budget host height initial.length width := by
  cases host
  · exact python_closed p height width within initial accumulator value valid degree positive coefficient ha hv bits cache cacheValid
  · exact ⟨value_bounded true p height width within initial accumulator value degree coefficient cache,cacheValid,
      csharp_cost p height width within initial accumulator value valid degree positive coefficient ha hv bits cache cacheValid⟩

theorem reciprocal_preserved (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int)
    (coefficient : Int) (cache : Cache) (correct : Reciprocal p initial cache) :
    Reciprocal p initial (step host p initial accumulator value coefficient cache).state := by
  cases host
  · exact SchoofModularSumWork.state_reciprocal false p initial _ _ _
      (SchoofModularProductWork.state_reciprocal false p initial accumulator value cache correct)
  · exact correct

end Cryptopals.SEAAtkinComposeCellWork
