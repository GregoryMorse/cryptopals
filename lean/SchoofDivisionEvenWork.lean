import SchoofDivisionTaggedWork

set_option autoImplicit false

/-! Tagged even numerator: the four side products, checked difference and
conditional final middle product. A failed parity check is not replaced
with a zero polynomial and does not execute the final product. -/
namespace Cryptopals.SchoofDivisionEvenWork

open SchoofTorsionRing SchoofIntBridge SchoofSignedProductWork SchoofCanonicalCoefficients
open SchoofDivisionPrimitiveWork
open SchoofDivisionTaggedWork hiding cost budget cost_bound products_bounded

def left (p : Nat) (f : List Int) (upper input : Value) : Value :=
  sourceTaggedMul p f upper (sourceTaggedMul p f input input)

def right (p : Nat) (f : List Int) (lower input : Value) : Value :=
  sourceTaggedMul p f lower (sourceTaggedMul p f input input)

def width (inputWidth : Nat) : Nat := 4*inputWidth+12

theorem factors_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (upper inputLeft lower inputRight : Value) (hf : f.length ≤ 4)
    (hu : upper.coefficient.length ≤ inputWidth) (hl : inputLeft.coefficient.length ≤ inputWidth)
    (hlo : lower.coefficient.length ≤ inputWidth) (hr : inputRight.coefficient.length ≤ inputWidth) :
    BoundedValue height (3*inputWidth+8) (left p f upper inputLeft) ∧
      BoundedValue height (3*inputWidth+8) (right p f lower inputRight) := by
  have ls := output_bounded p height inputWidth inputWidth 4 positive within f inputLeft inputLeft hf hl hl
  have rs := output_bounded p height inputWidth inputWidth 4 positive within f inputRight inputRight hf hr hr
  have first := output_bounded p height inputWidth (inputWidth+inputWidth+4) 4 positive within f
    upper _ hf hu ls.1
  have second := output_bounded p height inputWidth (inputWidth+inputWidth+4) 4 positive within f
    lower _ hf hlo rs.1
  exact ⟨bounded_mono_width height _ _ _ first (by omega),bounded_mono_width height _ _ _ second (by omega)⟩

def differenceValue (p : Nat) (f : List Int) (upper inputLeft lower inputRight : Value) : Value :=
  ⟨sourceIntegerDifference p (left p f upper inputLeft).coefficient
    (right p f lower inputRight).coefficient,(left p f upper inputLeft).usesY⟩

theorem difference_bounded_value (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (upper inputLeft lower inputRight : Value) (hf : f.length ≤ 4)
    (hu : upper.coefficient.length ≤ inputWidth) (hl : inputLeft.coefficient.length ≤ inputWidth)
    (hlo : lower.coefficient.length ≤ inputWidth) (hr : inputRight.coefficient.length ≤ inputWidth) :
    BoundedValue height (3*inputWidth+8) (differenceValue p f upper inputLeft lower inputRight) := by
  have sides := factors_bounded p height inputWidth positive within f upper inputLeft lower inputRight hf hu hl hlo hr
  have output := difference_bounded p height (3*inputWidth+8) (3*inputWidth+8)
    positive within _ _ sides.1.1 sides.2.1
  simpa only [BoundedValue,differenceValue,max_self] using output

theorem candidate_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (middle upper inputLeft lower inputRight : Value) (hf : f.length ≤ 4)
    (hm : middle.coefficient.length ≤ inputWidth) (hu : upper.coefficient.length ≤ inputWidth)
    (hl : inputLeft.coefficient.length ≤ inputWidth) (hlo : lower.coefficient.length ≤ inputWidth)
    (hr : inputRight.coefficient.length ≤ inputWidth) :
    BoundedValue height (width inputWidth)
      (sourceTaggedMul p f middle (differenceValue p f upper inputLeft lower inputRight)) := by
  have difference := difference_bounded_value p height inputWidth positive within f upper inputLeft lower inputRight hf hu hl hlo hr
  have output := output_bounded p height inputWidth (3*inputWidth+8) 4 positive within
    f middle _ hf hm difference.1
  exact bounded_mono_width height _ _ _ output (by unfold width; omega)

theorem returned_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (middle upper inputLeft lower inputRight answer : Value) (hf : f.length ≤ 4)
    (hm : middle.coefficient.length ≤ inputWidth) (hu : upper.coefficient.length ≤ inputWidth)
    (hl : inputLeft.coefficient.length ≤ inputWidth) (hlo : lower.coefficient.length ≤ inputWidth)
    (hr : inputRight.coefficient.length ≤ inputWidth)
    (returned : SchoofDivisionSteps.evenNumerator p f middle upper inputLeft lower inputRight=some answer) :
    BoundedValue height (width inputWidth) answer := by
  change (sourceTaggedDifference p (left p f upper inputLeft) (right p f lower inputRight)).map
    (sourceTaggedMul p f middle)=some answer at returned
  unfold sourceTaggedDifference at returned
  split at returned
  · have same := Option.some.inj returned
    cases same
    exact candidate_bounded p height inputWidth positive within f middle upper inputLeft lower inputRight hf hm hu hl hlo hr
  · cases returned

def products (p : Nat) (f : List Int) (middle upper inputLeft lower inputRight : Value) :
    List (List Int×List Int) :=
  SchoofDivisionTaggedWork.products p f inputLeft inputLeft++
    SchoofDivisionTaggedWork.products p f upper (sourceTaggedMul p f inputLeft inputLeft)++
    SchoofDivisionTaggedWork.products p f inputRight inputRight++
    SchoofDivisionTaggedWork.products p f lower (sourceTaggedMul p f inputRight inputRight)++
    if (left p f upper inputLeft).usesY=(right p f lower inputRight).usesY then
      SchoofDivisionTaggedWork.products p f middle (differenceValue p f upper inputLeft lower inputRight)
    else []

theorem product_count (p : Nat) (f : List Int) (middle upper inputLeft lower inputRight : Value) :
    (products p f middle upper inputLeft lower inputRight).length ≤ 10 := by
  have a := product_count_bound p f inputLeft inputLeft
  have b := product_count_bound p f upper (sourceTaggedMul p f inputLeft inputLeft)
  have c := product_count_bound p f inputRight inputRight
  have d := product_count_bound p f lower (sourceTaggedMul p f inputRight inputRight)
  have e := product_count_bound p f middle (differenceValue p f upper inputLeft lower inputRight)
  unfold products
  split <;> simp only [List.length_append,List.length_nil] <;> omega

theorem products_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (middle upper inputLeft lower inputRight : Value) (hf : Bounded height 4 f)
    (hm : BoundedValue height inputWidth middle) (hu : BoundedValue height inputWidth upper)
    (hl : BoundedValue height inputWidth inputLeft) (hlo : BoundedValue height inputWidth lower)
    (hr : BoundedValue height inputWidth inputRight) :
    ∀ pair ∈ products p f middle upper inputLeft lower inputRight,
      Bounded height (width inputWidth) pair.1 ∧ Bounded height (width inputWidth) pair.2 := by
  have squareSize : inputWidth+inputWidth ≤ width inputWidth := by unfold width; omega
  have sideSize : inputWidth+(inputWidth+inputWidth+4) ≤ width inputWidth := by unfold width; omega
  have finalSize : inputWidth+(3*inputWidth+8) ≤ width inputWidth := by unfold width; omega
  have fsize : 4 ≤ width inputWidth := by unfold width; omega
  have ls := output_bounded p height inputWidth inputWidth 4 positive within f inputLeft inputLeft hf.1 hl.1 hl.1
  have rs := output_bounded p height inputWidth inputWidth 4 positive within f inputRight inputRight hf.1 hr.1 hr.1
  have difference := difference_bounded_value p height inputWidth positive within f upper inputLeft lower inputRight hf.1 hu.1 hl.1 hlo.1 hr.1
  intro pair member
  simp only [products,List.mem_append] at member
  rcases member with (((a | b) | c) | d) | e
  · exact SchoofDivisionTaggedWork.products_bounded p height inputWidth inputWidth 4 _ positive within f
      inputLeft inputLeft hf hl hl squareSize fsize pair a
  · exact SchoofDivisionTaggedWork.products_bounded p height inputWidth (inputWidth+inputWidth+4) 4 _ positive within f
      upper _ hf hu ls sideSize fsize pair b
  · exact SchoofDivisionTaggedWork.products_bounded p height inputWidth inputWidth 4 _ positive within f
      inputRight inputRight hf hr hr squareSize fsize pair c
  · exact SchoofDivisionTaggedWork.products_bounded p height inputWidth (inputWidth+inputWidth+4) 4 _ positive within f
      lower _ hf hlo rs sideSize fsize pair d
  · split at e
    · exact SchoofDivisionTaggedWork.products_bounded p height inputWidth (3*inputWidth+8) 4 _ positive within f
        middle _ hf hm difference finalSize fsize pair e
    · cases e

def cost (csharp : Bool) (p : Nat) (f : List Int) (middle upper inputLeft lower inputRight : Value) : Nat :=
  SchoofDivisionTaggedWork.cost csharp p f inputLeft inputLeft+
    SchoofDivisionTaggedWork.cost csharp p f upper (sourceTaggedMul p f inputLeft inputLeft)+
    SchoofDivisionTaggedWork.cost csharp p f inputRight inputRight+
    SchoofDivisionTaggedWork.cost csharp p f lower (sourceTaggedMul p f inputRight inputRight)+
    (if (left p f upper inputLeft).usesY=(right p f lower inputRight).usesY then
      differenceCost p (left p f upper inputLeft).coefficient (right p f lower inputRight).coefficient+
        SchoofDivisionTaggedWork.cost csharp p f middle (differenceValue p f upper inputLeft lower inputRight)
    else 0)+128

def budget (height inputWidth : Nat) : Nat :=
  5*SchoofDivisionTaggedWork.budget height 4 (width inputWidth)+differenceBudget height (width inputWidth)+128

theorem cost_bound (csharp : Bool) (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (middle upper inputLeft lower inputRight : Value) (hf : Bounded height 4 f)
    (hm : BoundedValue height inputWidth middle) (hu : BoundedValue height inputWidth upper)
    (hl : BoundedValue height inputWidth inputLeft) (hlo : BoundedValue height inputWidth lower)
    (hr : BoundedValue height inputWidth inputRight) :
    cost csharp p f middle upper inputLeft lower inputRight ≤ budget height inputWidth := by
  have squareSize : inputWidth+inputWidth ≤ width inputWidth := by unfold width; omega
  have sideSize : inputWidth+(inputWidth+inputWidth+4) ≤ width inputWidth := by unfold width; omega
  have finalSize : inputWidth+(3*inputWidth+8) ≤ width inputWidth := by unfold width; omega
  have fsize : 4 ≤ width inputWidth := by unfold width; omega
  have ls := output_bounded p height inputWidth inputWidth 4 positive within f inputLeft inputLeft hf.1 hl.1 hl.1
  have rs := output_bounded p height inputWidth inputWidth 4 positive within f inputRight inputRight hf.1 hr.1 hr.1
  have sides := factors_bounded p height inputWidth positive within f upper inputLeft lower inputRight hf.1 hu.1 hl.1 hlo.1 hr.1
  have sideBound : 3*inputWidth+8 ≤ width inputWidth := by unfold width; omega
  have lb := bounded_mono_width height _ _ _ sides.1 sideBound
  have rb := bounded_mono_width height _ _ _ sides.2 sideBound
  have diffValue := difference_bounded_value p height inputWidth positive within f upper inputLeft lower inputRight hf.1 hu.1 hl.1 hlo.1 hr.1
  have a := SchoofDivisionTaggedWork.cost_bound csharp p height inputWidth inputWidth 4 _ positive within f inputLeft inputLeft hf hl hl squareSize fsize
  have b := SchoofDivisionTaggedWork.cost_bound csharp p height inputWidth (inputWidth+inputWidth+4) 4 _ positive within f upper _ hf hu ls sideSize fsize
  have c := SchoofDivisionTaggedWork.cost_bound csharp p height inputWidth inputWidth 4 _ positive within f inputRight inputRight hf hr hr squareSize fsize
  have d := SchoofDivisionTaggedWork.cost_bound csharp p height inputWidth (inputWidth+inputWidth+4) 4 _ positive within f lower _ hf hlo rs sideSize fsize
  have e := SchoofDivisionTaggedWork.cost_bound csharp p height inputWidth (3*inputWidth+8) 4 _ positive within f middle _ hf hm diffValue finalSize fsize
  have diff := difference_cost_bound p height (width inputWidth) positive within _ _ lb rb
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (output_canonical p f upper _))
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (output_canonical p f lower _))
  unfold cost budget
  split <;> omega

end Cryptopals.SchoofDivisionEvenWork
