import SchoofDivisionPrimitiveWork
import SchoofDivisionFreeMemo

set_option autoImplicit false

/-! Literal division-free recurrence operands, including every square,
cube, chosen-side fourth-power multiplication and final numerator product.
The prepared fourth-power factor is an input, not recomputed per node. -/
namespace Cryptopals.SchoofDivisionFreeWork

open SchoofIntBridge SchoofSignedProductWork SchoofCanonicalCoefficients
open SchoofDivisionPrimitiveWork

def width (inputWidth : Nat) : Nat := 4*inputWidth+12

def cube (p : Nat) (value : List Int) : List Int :=
  multiplyIntegerLoopsSkip p (multiplyIntegerLoopsSkip p value value) value

def cubeProducts (p : Nat) (value : List Int) : List (List Int×List Int) :=
  [(value,value),(multiplyIntegerLoopsSkip p value value,value)]

theorem cube_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (value : List Int) (bounded : value.length ≤ inputWidth) :
    Bounded height (3*inputWidth) (cube p value) := by
  have first := product_bounded p height inputWidth inputWidth positive within value value bounded bounded
  have second := product_bounded p height (inputWidth+inputWidth) inputWidth positive within
    (multiplyIntegerLoopsSkip p value value) value first.1 bounded
  exact bounded_mono_width height _ _ _ second (by omega)

theorem cube_products_bounded (p height inputWidth largeWidth : Nat) (positive : 0 < p)
    (within : p < 2^height) (value : List Int) (bounded : Bounded height inputWidth value)
    (size : 3*inputWidth ≤ largeWidth) :
    ∀ pair ∈ cubeProducts p value,
      Bounded height largeWidth pair.1 ∧ Bounded height largeWidth pair.2 := by
  have valueBound := bounded_mono_width height inputWidth largeWidth value bounded (by omega)
  have square := product_bounded p height inputWidth inputWidth positive within value value bounded.1 bounded.1
  have squareBound := bounded_mono_width height (inputWidth+inputWidth) largeWidth _ square (by omega)
  intro pair member
  simp only [cubeProducts,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl
  · exact ⟨valueBound,valueBound⟩
  · exact ⟨squareBound,valueBound⟩

def oddLeft (p : Nat) (upper middle : List Int) : List Int := multiplyIntegerLoopsSkip p upper (cube p middle)
def oddRight (p : Nat) (lower high : List Int) : List Int := multiplyIntegerLoopsSkip p lower (cube p high)

def oddValue (p : Nat) (factor : List Int) (m : Nat) (upper middle lower high : List Int) : List Int :=
  if m%2=0 then sourceIntegerDifference p
    (multiplyIntegerLoopsSkip p (oddLeft p upper middle) factor) (oddRight p lower high)
  else sourceIntegerDifference p (oddLeft p upper middle)
    (multiplyIntegerLoopsSkip p (oddRight p lower high) factor)

theorem odd_value_literal (p : Nat) (factor : List Int) (m : Nat) (upper middle lower high : List Int) :
    oddValue p factor m upper middle lower high =
      SchoofDivisionFreeMemo.oddPrepared p factor m upper middle lower high := by rfl

theorem odd_factors_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (upper middle lower high : List Int)
    (hu : upper.length ≤ inputWidth) (hm : middle.length ≤ inputWidth)
    (hl : lower.length ≤ inputWidth) (hh : high.length ≤ inputWidth) :
    Bounded height (4*inputWidth) (oddLeft p upper middle) ∧
      Bounded height (4*inputWidth) (oddRight p lower high) := by
  have mc := cube_bounded p height inputWidth positive within middle hm
  have hc := cube_bounded p height inputWidth positive within high hh
  have first := product_bounded p height inputWidth (3*inputWidth) positive within upper (cube p middle) hu mc.1
  have second := product_bounded p height inputWidth (3*inputWidth) positive within lower (cube p high) hl hc.1
  exact ⟨bounded_mono_width height _ _ _ first (by omega),
    bounded_mono_width height _ _ _ second (by omega)⟩

theorem odd_value_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (factor : List Int) (m : Nat) (upper middle lower high : List Int) (factorLength : factor.length ≤ 7)
    (hu : upper.length ≤ inputWidth) (hm : middle.length ≤ inputWidth)
    (hl : lower.length ≤ inputWidth) (hh : high.length ≤ inputWidth) :
    Bounded height (4*inputWidth+7) (oddValue p factor m upper middle lower high) := by
  have factors := odd_factors_bounded p height inputWidth positive within upper middle lower high hu hm hl hh
  have chosenLeft := product_bounded p height (4*inputWidth) 7 positive within _ factor factors.1.1 factorLength
  have chosenRight := product_bounded p height (4*inputWidth) 7 positive within _ factor factors.2.1 factorLength
  unfold oddValue
  split
  · exact bounded_mono_width height _ _ _
      (difference_bounded p height (4*inputWidth+7) (4*inputWidth) positive within _ _
        chosenLeft.1 factors.2.1) (by omega)
  · exact bounded_mono_width height _ _ _
      (difference_bounded p height (4*inputWidth) (4*inputWidth+7) positive within _ _
        factors.1.1 chosenRight.1) (by omega)

def oddProducts (p : Nat) (factor : List Int) (m : Nat) (upper middle lower high : List Int) :
    List (List Int×List Int) :=
  cubeProducts p middle++[(upper,cube p middle)]++
    cubeProducts p high++[(lower,cube p high)]++
    [((if m%2=0 then oddLeft p upper middle else oddRight p lower high),factor)]

theorem odd_product_count (p : Nat) (factor : List Int) (m : Nat) (upper middle lower high : List Int) :
    (oddProducts p factor m upper middle lower high).length=7 := by
  simp only [oddProducts,cubeProducts,List.length_append,List.length_cons,List.length_nil]

theorem odd_products_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (factor : List Int) (m : Nat) (upper middle lower high : List Int)
    (hf : Bounded height 7 factor) (hu : Bounded height inputWidth upper)
    (hm : Bounded height inputWidth middle) (hl : Bounded height inputWidth lower)
    (hh : Bounded height inputWidth high) :
    ∀ pair ∈ oddProducts p factor m upper middle lower high,
      Bounded height (width inputWidth) pair.1 ∧ Bounded height (width inputWidth) pair.2 := by
  have cubeSize : 3*inputWidth ≤ width inputWidth := by unfold width; omega
  have inputSize : inputWidth ≤ width inputWidth := by unfold width; omega
  have factorSize : 7 ≤ width inputWidth := by unfold width; omega
  have outerSize : 4*inputWidth ≤ width inputWidth := by unfold width; omega
  have factors := odd_factors_bounded p height inputWidth positive within upper middle lower high hu.1 hm.1 hl.1 hh.1
  have ub := bounded_mono_width height _ _ upper hu inputSize
  have lb := bounded_mono_width height _ _ lower hl inputSize
  have mc := bounded_mono_width height _ _ _ (cube_bounded p height inputWidth positive within middle hm.1) cubeSize
  have hc := bounded_mono_width height _ _ _ (cube_bounded p height inputWidth positive within high hh.1) cubeSize
  have fb := bounded_mono_width height _ _ factor hf factorSize
  have chosen : Bounded height (width inputWidth)
      (if m%2=0 then oddLeft p upper middle else oddRight p lower high) := by
    split
    · exact bounded_mono_width height _ _ _ factors.1 outerSize
    · exact bounded_mono_width height _ _ _ factors.2 outerSize
  intro pair member
  simp only [oddProducts,List.mem_append,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with (((first | second) | third) | fourth) | last
  · exact cube_products_bounded p height inputWidth _ positive within middle hm cubeSize pair first
  · cases second
    exact ⟨ub,mc⟩
  · exact cube_products_bounded p height inputWidth _ positive within high hh cubeSize pair third
  · cases fourth
    exact ⟨lb,hc⟩
  · cases last
    exact ⟨chosen,fb⟩

def evenLeft (p : Nat) (upper left : List Int) : List Int :=
  multiplyIntegerLoopsSkip p (multiplyIntegerLoopsSkip p left left) upper
def evenRight (p : Nat) (lower right : List Int) : List Int :=
  multiplyIntegerLoopsSkip p lower (multiplyIntegerLoopsSkip p right right)

def evenValue (p : Nat) (middle upper left lower right : List Int) : List Int :=
  multiplyIntegerLoopsSkip p middle (sourceIntegerDifference p
    (evenLeft p upper left) (evenRight p lower right))

theorem even_value_literal (p : Nat) (middle upper left lower right : List Int) :
    evenValue p middle upper left lower right=SchoofDivisionFree.evenStep p middle upper left lower right := by rfl

theorem even_factors_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (upper left lower right : List Int)
    (hu : upper.length ≤ inputWidth) (hl : left.length ≤ inputWidth)
    (hlo : lower.length ≤ inputWidth) (hr : right.length ≤ inputWidth) :
    Bounded height (3*inputWidth) (evenLeft p upper left) ∧
      Bounded height (3*inputWidth) (evenRight p lower right) := by
  have ls := product_bounded p height inputWidth inputWidth positive within left left hl hl
  have rs := product_bounded p height inputWidth inputWidth positive within right right hr hr
  have first := product_bounded p height (inputWidth+inputWidth) inputWidth positive within _ upper ls.1 hu
  have second := product_bounded p height inputWidth (inputWidth+inputWidth) positive within lower _ hlo rs.1
  exact ⟨bounded_mono_width height _ _ _ first (by omega),
    bounded_mono_width height _ _ _ second (by omega)⟩

theorem even_value_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (middle upper left lower right : List Int) (hm : middle.length ≤ inputWidth)
    (hu : upper.length ≤ inputWidth) (hl : left.length ≤ inputWidth)
    (hlo : lower.length ≤ inputWidth) (hr : right.length ≤ inputWidth) :
    Bounded height (4*inputWidth) (evenValue p middle upper left lower right) := by
  have factors := even_factors_bounded p height inputWidth positive within upper left lower right hu hl hlo hr
  have difference := difference_bounded p height (3*inputWidth) (3*inputWidth) positive within _ _ factors.1.1 factors.2.1
  have output := product_bounded p height inputWidth (3*inputWidth) positive within middle _ hm
    (by simpa only [max_self] using difference.1)
  exact bounded_mono_width height _ _ _ output (by omega)

def evenProducts (p : Nat) (middle upper left lower right : List Int) : List (List Int×List Int) :=
  [(left,left),(multiplyIntegerLoopsSkip p left left,upper),(right,right),
    (lower,multiplyIntegerLoopsSkip p right right),
    (middle,sourceIntegerDifference p (evenLeft p upper left) (evenRight p lower right))]

theorem even_product_count (p : Nat) (middle upper left lower right : List Int) :
    (evenProducts p middle upper left lower right).length=5 := by rfl

theorem even_products_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (middle upper left lower right : List Int) (hm : Bounded height inputWidth middle)
    (hu : Bounded height inputWidth upper) (hl : Bounded height inputWidth left)
    (hlo : Bounded height inputWidth lower) (hr : Bounded height inputWidth right) :
    ∀ pair ∈ evenProducts p middle upper left lower right,
      Bounded height (width inputWidth) pair.1 ∧ Bounded height (width inputWidth) pair.2 := by
  have inputSize : inputWidth ≤ width inputWidth := by unfold width; omega
  have squareSize : inputWidth+inputWidth ≤ width inputWidth := by unfold width; omega
  have factorSize : 3*inputWidth ≤ width inputWidth := by unfold width; omega
  have ls := product_bounded p height inputWidth inputWidth positive within left left hl.1 hl.1
  have rs := product_bounded p height inputWidth inputWidth positive within right right hr.1 hr.1
  have factors := even_factors_bounded p height inputWidth positive within upper left lower right hu.1 hl.1 hlo.1 hr.1
  have difference := difference_bounded p height (3*inputWidth) (3*inputWidth) positive within _ _ factors.1.1 factors.2.1
  have db : Bounded height (width inputWidth)
      (sourceIntegerDifference p (evenLeft p upper left) (evenRight p lower right)) :=
    bounded_mono_width height _ _ _ difference (by omega)
  intro pair member
  simp only [evenProducts,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl
  · exact ⟨bounded_mono_width height _ _ _ hl inputSize,bounded_mono_width height _ _ _ hl inputSize⟩
  · exact ⟨bounded_mono_width height _ _ _ ls squareSize,bounded_mono_width height _ _ _ hu inputSize⟩
  · exact ⟨bounded_mono_width height _ _ _ hr inputSize,bounded_mono_width height _ _ _ hr inputSize⟩
  · exact ⟨bounded_mono_width height _ _ _ hlo inputSize,bounded_mono_width height _ _ _ rs squareSize⟩
  · exact ⟨bounded_mono_width height _ _ _ hm inputSize,db⟩

def productsCost (csharp : Bool) (p : Nat) (operations : List (List Int×List Int)) : Nat :=
  (operations.map (fun pair => multiplyCost csharp p pair.1 pair.2)).sum

theorem products_cost_bound (csharp : Bool) (p height width : Nat) (within : p < 2^height)
    (operations : List (List Int×List Int))
    (bounded : ∀ pair ∈ operations, Bounded height width pair.1 ∧ Bounded height width pair.2) :
    productsCost csharp p operations ≤ operations.length*multiplyBudget height width := by
  apply SchoofSubtractionRowWork.sum_map_bound
  intro pair member
  have operands := bounded pair member
  exact multiply_cost_bound csharp p height width within _ _ operands.1 operands.2

def oddDifferenceLeft (p : Nat) (factor : List Int) (m : Nat) (upper middle : List Int) : List Int :=
  if m%2=0 then multiplyIntegerLoopsSkip p (oddLeft p upper middle) factor else oddLeft p upper middle

def oddDifferenceRight (p : Nat) (factor : List Int) (m : Nat) (lower high : List Int) : List Int :=
  if m%2=0 then oddRight p lower high else multiplyIntegerLoopsSkip p (oddRight p lower high) factor

theorem odd_difference_inputs_bounded (p height inputWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (factor : List Int) (m : Nat) (upper middle lower high : List Int) (factorLength : factor.length ≤ 7)
    (hu : upper.length ≤ inputWidth) (hm : middle.length ≤ inputWidth)
    (hl : lower.length ≤ inputWidth) (hh : high.length ≤ inputWidth) :
    Bounded height (width inputWidth) (oddDifferenceLeft p factor m upper middle) ∧
      Bounded height (width inputWidth) (oddDifferenceRight p factor m lower high) := by
  have factors := odd_factors_bounded p height inputWidth positive within upper middle lower high hu hm hl hh
  have chosenLeft := product_bounded p height (4*inputWidth) 7 positive within _ factor factors.1.1 factorLength
  have chosenRight := product_bounded p height (4*inputWidth) 7 positive within _ factor factors.2.1 factorLength
  have small : 4*inputWidth ≤ width inputWidth := by unfold width; omega
  have large : 4*inputWidth+7 ≤ width inputWidth := by unfold width; omega
  unfold oddDifferenceLeft oddDifferenceRight
  by_cases parity : m%2=0
  · simp only [ite_eq_left parity]
    exact ⟨bounded_mono_width height _ _ _ chosenLeft large,
      bounded_mono_width height _ _ _ factors.2 small⟩
  · simp only [ite_eq_right parity]
    exact ⟨bounded_mono_width height _ _ _ factors.1 small,
      bounded_mono_width height _ _ _ chosenRight large⟩

theorem odd_difference_inputs_canonical (p : Nat) (positive : 0 < p) (factor : List Int)
    (m : Nat) (upper middle lower high : List Int) :
    Canonical p (oddDifferenceLeft p factor m upper middle) ∧
      Canonical p (oddDifferenceRight p factor m lower high) := by
  unfold oddDifferenceLeft oddDifferenceRight
  by_cases parity : m%2=0
  · simp only [ite_eq_left parity]
    exact ⟨SchoofPolynomialArrayBounds.canonical_cells p positive _ (product_canonical p _ _),
      SchoofPolynomialArrayBounds.canonical_cells p positive _ (product_canonical p _ _)⟩
  · simp only [ite_eq_right parity]
    exact ⟨SchoofPolynomialArrayBounds.canonical_cells p positive _ (product_canonical p _ _),
      SchoofPolynomialArrayBounds.canonical_cells p positive _ (product_canonical p _ _)⟩

def oddCost (csharp : Bool) (p : Nat) (factor : List Int) (m : Nat)
    (upper middle lower high : List Int) : Nat :=
  productsCost csharp p (oddProducts p factor m upper middle lower high)+
    differenceCost p (oddDifferenceLeft p factor m upper middle)
      (oddDifferenceRight p factor m lower high)+128

def oddBudget (height inputWidth : Nat) : Nat :=
  7*multiplyBudget height (width inputWidth)+differenceBudget height (width inputWidth)+128

theorem odd_cost_bound (csharp : Bool) (p height inputWidth : Nat) (positive : 0 < p)
    (within : p < 2^height) (factor : List Int) (m : Nat) (upper middle lower high : List Int)
    (hf : Bounded height 7 factor) (hu : Bounded height inputWidth upper)
    (hm : Bounded height inputWidth middle) (hl : Bounded height inputWidth lower)
    (hh : Bounded height inputWidth high) :
    oddCost csharp p factor m upper middle lower high ≤ oddBudget height inputWidth := by
  have operations := products_cost_bound csharp p height (width inputWidth) within _
    (odd_products_bounded p height inputWidth positive within factor m upper middle lower high hf hu hm hl hh)
  rw [odd_product_count] at operations
  have sides := odd_difference_inputs_bounded p height inputWidth positive within factor m upper middle lower high hf.1 hu.1 hm.1 hl.1 hh.1
  have canonical := odd_difference_inputs_canonical p positive factor m upper middle lower high
  have difference := difference_cost_bound p height (width inputWidth) positive within _ _ sides.1 sides.2 canonical.1 canonical.2
  exact Nat.add_le_add_right (Nat.add_le_add operations difference) 128

def evenCost (csharp : Bool) (p : Nat) (middle upper left lower right : List Int) : Nat :=
  productsCost csharp p (evenProducts p middle upper left lower right)+
    differenceCost p (evenLeft p upper left) (evenRight p lower right)+128

def evenBudget (height inputWidth : Nat) : Nat :=
  5*multiplyBudget height (width inputWidth)+differenceBudget height (width inputWidth)+128

theorem even_cost_bound (csharp : Bool) (p height inputWidth : Nat) (positive : 0 < p)
    (within : p < 2^height) (middle upper left lower right : List Int)
    (hm : Bounded height inputWidth middle) (hu : Bounded height inputWidth upper)
    (hl : Bounded height inputWidth left) (hlo : Bounded height inputWidth lower)
    (hr : Bounded height inputWidth right) :
    evenCost csharp p middle upper left lower right ≤ evenBudget height inputWidth := by
  have operations := products_cost_bound csharp p height (width inputWidth) within _
    (even_products_bounded p height inputWidth positive within middle upper left lower right hm hu hl hlo hr)
  rw [even_product_count] at operations
  have factors := even_factors_bounded p height inputWidth positive within upper left lower right hu.1 hl.1 hlo.1 hr.1
  have size : 3*inputWidth ≤ width inputWidth := by unfold width; omega
  have lb := bounded_mono_width height _ _ _ factors.1 size
  have rb := bounded_mono_width height _ _ _ factors.2 size
  have difference := difference_cost_bound p height (width inputWidth) positive within _ _ lb rb
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (product_canonical p _ _))
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (product_canonical p _ _))
  exact Nat.add_le_add_right (Nat.add_le_add operations difference) 128

end Cryptopals.SchoofDivisionFreeWork
