import SchoofDivisionTaggedWork

set_option autoImplicit false

/-! Complete ordinary-product operands and local work of the tagged odd
recurrence. Temporary bounds follow the actual products, not the degree of
the final cancellation result. Parity failures retain the reached work. -/
namespace Cryptopals.SchoofDivisionOddWork

open SchoofTorsionRing SchoofIntBridge SchoofSignedProductWork SchoofCanonicalCoefficients
open SchoofDivisionPrimitiveWork
open SchoofDivisionTaggedWork hiding cost budget cost_bound

def left (p : Nat) (f : List Int) (upper middle : Value) : Value :=
  sourceTaggedMul p f upper (sourceTaggedCube p f middle)

def right (p : Nat) (f : List Int) (lower high : Value) : Value :=
  sourceTaggedMul p f lower (sourceTaggedCube p f high)

def width (inputWidth : Nat) : Nat := 4*inputWidth+12

theorem factors_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (upper middle lower high : Value) (hf : f.length ≤ 4)
    (hu : upper.coefficient.length ≤ inputWidth) (hm : middle.coefficient.length ≤ inputWidth)
    (hl : lower.coefficient.length ≤ inputWidth) (hh : high.coefficient.length ≤ inputWidth) :
    BoundedValue height (width inputWidth) (left p f upper middle) ∧
      BoundedValue height (width inputWidth) (right p f lower high) := by
  have mc := cube_bounded p height inputWidth 4 positive within f middle hf hm
  have hc := cube_bounded p height inputWidth 4 positive within f high hf hh
  have first := output_bounded p height inputWidth (3*inputWidth+2*4) 4 positive within
    f upper (sourceTaggedCube p f middle) hf hu mc.1
  have second := output_bounded p height inputWidth (3*inputWidth+2*4) 4 positive within
    f lower (sourceTaggedCube p f high) hf hl hc.1
  exact ⟨bounded_mono_width height _ _ _ first (by unfold width; omega),
    bounded_mono_width height _ _ _ second (by unfold width; omega)⟩

def products (p : Nat) (f : List Int) (upper middle lower high : Value) :
    List (List Int×List Int) :=
  cubeProducts p f middle++
    SchoofDivisionTaggedWork.products p f upper (sourceTaggedCube p f middle)++
    cubeProducts p f high++
    SchoofDivisionTaggedWork.products p f lower (sourceTaggedCube p f high)

theorem products_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (upper middle lower high : Value) (hf : Bounded height 4 f)
    (hu : BoundedValue height inputWidth upper) (hm : BoundedValue height inputWidth middle)
    (hl : BoundedValue height inputWidth lower) (hh : BoundedValue height inputWidth high) :
    ∀ pair ∈ products p f upper middle lower high,
      Bounded height (width inputWidth) pair.1 ∧ Bounded height (width inputWidth) pair.2 := by
  have mc := cube_bounded p height inputWidth 4 positive within f middle hf.1 hm.1
  have hc := cube_bounded p height inputWidth 4 positive within f high hf.1 hh.1
  have cubesize : 3*inputWidth+2*4 ≤ width inputWidth := by unfold width; omega
  have outersize : inputWidth+(3*inputWidth+2*4) ≤ width inputWidth := by unfold width; omega
  have fsize : 4 ≤ width inputWidth := by unfold width; omega
  intro pair member
  simp only [products,List.mem_append] at member
  rcases member with ((first | second) | third) | fourth
  · exact cube_products_bounded p height inputWidth 4 _ positive within f middle hf hm cubesize pair first
  · exact SchoofDivisionTaggedWork.products_bounded p height inputWidth (3*inputWidth+2*4) 4 _
      positive within f upper _ hf hu mc outersize fsize pair second
  · exact cube_products_bounded p height inputWidth 4 _ positive within f high hf hh cubesize pair third
  · exact SchoofDivisionTaggedWork.products_bounded p height inputWidth (3*inputWidth+2*4) 4 _
      positive within f lower _ hf hl hc outersize fsize pair fourth

theorem product_count (p : Nat) (f : List Int) (upper middle lower high : Value) :
    (products p f upper middle lower high).length ≤ 12 := by
  have a := cube_product_count p f middle
  have b := product_count_bound p f upper (sourceTaggedCube p f middle)
  have c := cube_product_count p f high
  have d := product_count_bound p f lower (sourceTaggedCube p f high)
  simp only [products,List.length_append]
  omega

theorem difference_returned_bounded (p height leftWidth rightWidth : Nat)
    (positive : 0 < p) (within : p < 2^height) (a b answer : Value)
    (ha : a.coefficient.length ≤ leftWidth) (hb : b.coefficient.length ≤ rightWidth)
    (returned : sourceTaggedDifference p a b=some answer) :
    BoundedValue height (max leftWidth rightWidth) answer := by
  unfold sourceTaggedDifference at returned
  split at returned
  · cases Option.some.inj returned
    exact difference_bounded p height leftWidth rightWidth positive within _ _ ha hb
  · cases returned

theorem returned_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (upper middle lower high answer : Value) (hf : f.length ≤ 4)
    (hu : upper.coefficient.length ≤ inputWidth) (hm : middle.coefficient.length ≤ inputWidth)
    (hl : lower.coefficient.length ≤ inputWidth) (hh : high.coefficient.length ≤ inputWidth)
    (returned : SchoofDivisionSteps.oddStep p f upper middle lower high=some answer) :
    BoundedValue height (width inputWidth) answer := by
  have factors := factors_bounded p height inputWidth positive within f upper middle lower high hf hu hm hl hh
  change (sourceTaggedDifference p (left p f upper middle) (right p f lower high)).bind
    (fun candidate => if candidate.usesY then none else some candidate)=some answer at returned
  cases observed : sourceTaggedDifference p (left p f upper middle) (right p f lower high) with
  | none => simp only [observed,Option.bind_none] at returned; cases returned
  | some candidate =>
      simp only [observed,Option.bind_some] at returned
      split at returned
      · cases returned
      · cases Option.some.inj returned
        simpa only [max_self] using difference_returned_bounded p height _ _ positive within
          _ _ _ factors.1.1 factors.2.1 observed

def cost (csharp : Bool) (p : Nat) (f : List Int) (upper middle lower high : Value) : Nat :=
  cubeCost csharp p f middle+
    SchoofDivisionTaggedWork.cost csharp p f upper (sourceTaggedCube p f middle)+
    cubeCost csharp p f high+
    SchoofDivisionTaggedWork.cost csharp p f lower (sourceTaggedCube p f high)+
    (if (left p f upper middle).usesY=(right p f lower high).usesY then
      differenceCost p (left p f upper middle).coefficient (right p f lower high).coefficient else 0)+128

def budget (height inputWidth : Nat) : Nat :=
  6*SchoofDivisionTaggedWork.budget height 4 (width inputWidth)+
    differenceBudget height (width inputWidth)+128

theorem cost_bound (csharp : Bool) (p height inputWidth : Nat) (positive : 0 < p)
    (within : p < 2^height) (f : List Int) (upper middle lower high : Value)
    (hf : Bounded height 4 f) (hu : BoundedValue height inputWidth upper)
    (hm : BoundedValue height inputWidth middle) (hl : BoundedValue height inputWidth lower)
    (hh : BoundedValue height inputWidth high) :
    cost csharp p f upper middle lower high ≤ budget height inputWidth := by
  have factors := factors_bounded p height inputWidth positive within f upper middle lower high hf.1 hu.1 hm.1 hl.1 hh.1
  have mc := cube_bounded p height inputWidth 4 positive within f middle hf.1 hm.1
  have hc := cube_bounded p height inputWidth 4 positive within f high hf.1 hh.1
  have cubesize : 3*inputWidth+2*4 ≤ width inputWidth := by unfold width; omega
  have outersize : inputWidth+(3*inputWidth+2*4) ≤ width inputWidth := by unfold width; omega
  have fsize : 4 ≤ width inputWidth := by unfold width; omega
  have a := cube_cost_bound csharp p height inputWidth 4 _ positive within f middle hf hm cubesize
  have b := SchoofDivisionTaggedWork.cost_bound csharp p height inputWidth (3*inputWidth+2*4) 4 _
    positive within f upper _ hf hu mc outersize fsize
  have c := cube_cost_bound csharp p height inputWidth 4 _ positive within f high hf hh cubesize
  have d := SchoofDivisionTaggedWork.cost_bound csharp p height inputWidth (3*inputWidth+2*4) 4 _
    positive within f lower _ hf hl hc outersize fsize
  have difference := difference_cost_bound p height (width inputWidth) positive within _ _ factors.1 factors.2
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (output_canonical p f upper _))
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (output_canonical p f lower _))
  unfold cost budget
  split <;> omega

end Cryptopals.SchoofDivisionOddWork
