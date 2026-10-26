import SchoofDivisionPrimitiveWork
import SchoofDivisionSteps

set_option autoImplicit false

/-! Every ordinary product reached by tagged multiplication and cubing,
including the conditional extra multiplication by the curve cubic. -/
namespace Cryptopals.SchoofDivisionTaggedWork

open SchoofIntBridge SchoofTorsionRing SchoofSignedProductWork
open SchoofDivisionPrimitiveWork

abbrev Value := Tagged (List Int)

def BoundedValue (height width : Nat) (value : Value) : Prop :=
  Bounded height width value.coefficient

def products (p : Nat) (f : List Int) (left right : Value) : List (List Int×List Int) :=
  (left.coefficient,right.coefficient) ::
    if left.usesY && right.usesY then
      [(multiplyIntegerLoopsSkip p left.coefficient right.coefficient,f)] else []

def cost (csharp : Bool) (p : Nat) (f : List Int) (left right : Value) : Nat :=
  multiplyCost csharp p left.coefficient right.coefficient+
    (if left.usesY && right.usesY then
      multiplyCost csharp p (multiplyIntegerLoopsSkip p left.coefficient right.coefficient) f+
        if csharp then normalizeCost p f else 0
    else 0)+64

def budget (height fWidth width : Nat) : Nat :=
  2*multiplyBudget height width+normalizeBudget height height fWidth+64

theorem output_bounded (p height leftWidth rightWidth fWidth : Nat) (positive : 0 < p)
    (within : p < 2^height) (f : List Int) (left right : Value)
    (hf : f.length ≤ fWidth) (hl : left.coefficient.length ≤ leftWidth)
    (hr : right.coefficient.length ≤ rightWidth) :
    BoundedValue height (leftWidth+rightWidth+fWidth) (sourceTaggedMul p f left right) := by
  have first := product_bounded p height leftWidth rightWidth positive within
    left.coefficient right.coefficient hl hr
  have second := product_bounded p height (leftWidth+rightWidth) fWidth positive within
    (multiplyIntegerLoopsSkip p left.coefficient right.coefficient) f first.1 hf
  have enlarged := bounded_mono_width height (leftWidth+rightWidth)
    (leftWidth+rightWidth+fWidth) _ first (by omega)
  cases lf : left.usesY <;> cases rf : right.usesY <;>
    simp only [BoundedValue,sourceTaggedMul,lf,rf,↓reduceIte]
  · exact enlarged
  · exact enlarged
  · exact enlarged
  · exact second

theorem output_canonical (p : Nat) (f : List Int) (left right : Value) :
    normalizeFieldArray p (sourceTaggedMul p f left right).coefficient =
      (sourceTaggedMul p f left right).coefficient := by
  have first := product_canonical p left.coefficient right.coefficient
  have second := product_canonical p (multiplyIntegerLoopsSkip p left.coefficient right.coefficient) f
  cases lf : left.usesY <;> cases rf : right.usesY <;>
    simp only [sourceTaggedMul,lf,rf,↓reduceIte]
  · exact first
  · exact first
  · exact first
  · exact second

theorem products_bounded (p height leftWidth rightWidth fWidth width : Nat) (positive : 0 < p)
    (within : p < 2^height) (f : List Int) (left right : Value)
    (hf : Bounded height fWidth f)
    (hl : BoundedValue height leftWidth left) (hr : BoundedValue height rightWidth right)
    (sum : leftWidth+rightWidth ≤ width) (fw : fWidth ≤ width) :
    ∀ pair ∈ products p f left right,
      Bounded height width pair.1 ∧ Bounded height width pair.2 := by
  have first := product_bounded p height leftWidth rightWidth positive within
    left.coefficient right.coefficient hl.1 hr.1
  have lb := bounded_mono_width height leftWidth width _ hl (by omega)
  have rb := bounded_mono_width height rightWidth width _ hr (by omega)
  have fb := bounded_mono_width height fWidth width f hf fw
  have firstBound := bounded_mono_width height (leftWidth+rightWidth) width _ first sum
  intro pair member
  simp only [products,List.mem_cons] at member
  rcases member with same | later
  · cases same
    exact ⟨lb,rb⟩
  · split at later
    · have same := List.mem_singleton.mp later
      cases same
      exact ⟨firstBound,fb⟩
    · cases later

theorem product_count_bound (p : Nat) (f : List Int) (left right : Value) :
    (products p f left right).length ≤ 2 := by
  unfold products
  split <;> simp

theorem cost_bound (csharp : Bool) (p height leftWidth rightWidth fWidth width : Nat)
    (positive : 0 < p) (within : p < 2^height) (f : List Int) (left right : Value)
    (hf : Bounded height fWidth f)
    (hl : BoundedValue height leftWidth left) (hr : BoundedValue height rightWidth right)
    (sum : leftWidth+rightWidth ≤ width) (fw : fWidth ≤ width) :
    cost csharp p f left right ≤ budget height fWidth width := by
  have firstValue := product_bounded p height leftWidth rightWidth positive within
    left.coefficient right.coefficient hl.1 hr.1
  have lb := bounded_mono_width height leftWidth width _ hl (by omega)
  have rb := bounded_mono_width height rightWidth width _ hr (by omega)
  have fb := bounded_mono_width height fWidth width f hf fw
  have firstBound := bounded_mono_width height (leftWidth+rightWidth) width _ firstValue sum
  have first := multiply_cost_bound csharp p height width within _ _ lb rb
  have second := multiply_cost_bound csharp p height width within _ _ firstBound fb
  have norm := normalize_cost_bound p height height fWidth within f hf
  unfold cost budget
  split
  · cases csharp <;> simp only [Bool.false_eq_true,↓reduceIte] <;> omega
  · omega

def cubeProducts (p : Nat) (f : List Int) (value : Value) : List (List Int×List Int) :=
  products p f value value++products p f (sourceTaggedMul p f value value) value

def cubeCost (csharp : Bool) (p : Nat) (f : List Int) (value : Value) : Nat :=
  cost csharp p f value value+cost csharp p f (sourceTaggedMul p f value value) value

theorem cube_bounded (p height width fWidth : Nat) (positive : 0 < p) (within : p < 2^height)
    (f : List Int) (value : Value) (hf : f.length ≤ fWidth)
    (bounded : value.coefficient.length ≤ width) :
    BoundedValue height (3*width+2*fWidth) (sourceTaggedCube p f value) := by
  have first := output_bounded p height width width fWidth positive within f value value hf bounded bounded
  have second := output_bounded p height (width+width+fWidth) width fWidth positive within f
    (sourceTaggedMul p f value value) value hf first.1 bounded
  exact bounded_mono_width height _ _ _ second (by omega)

theorem cube_products_bounded (p height inputWidth fWidth width : Nat) (positive : 0 < p)
    (within : p < 2^height) (f : List Int) (value : Value)
    (hf : Bounded height fWidth f) (bounded : BoundedValue height inputWidth value)
    (size : 3*inputWidth+2*fWidth ≤ width) :
    ∀ pair ∈ cubeProducts p f value,
      Bounded height width pair.1 ∧ Bounded height width pair.2 := by
  have first := output_bounded p height inputWidth inputWidth fWidth positive within
    f value value hf.1 bounded.1 bounded.1
  intro pair member
  rcases List.mem_append.mp member with head | tail
  · exact products_bounded p height inputWidth inputWidth fWidth width positive within f value value
      hf bounded bounded (by omega) (by omega) pair head
  · exact products_bounded p height (inputWidth+inputWidth+fWidth) inputWidth fWidth width
      positive within f _ value hf first bounded (by omega) (by omega) pair tail

theorem cube_product_count (p : Nat) (f : List Int) (value : Value) :
    (cubeProducts p f value).length ≤ 4 := by
  have first := product_count_bound p f value value
  have second := product_count_bound p f (sourceTaggedMul p f value value) value
  simp only [cubeProducts,List.length_append]
  omega

theorem cube_cost_bound (csharp : Bool) (p height inputWidth fWidth width : Nat)
    (positive : 0 < p) (within : p < 2^height) (f : List Int) (value : Value)
    (hf : Bounded height fWidth f) (bounded : BoundedValue height inputWidth value)
    (size : 3*inputWidth+2*fWidth ≤ width) :
    cubeCost csharp p f value ≤ 2*budget height fWidth width := by
  have firstValue := output_bounded p height inputWidth inputWidth fWidth positive within
    f value value hf.1 bounded.1 bounded.1
  have first := cost_bound csharp p height inputWidth inputWidth fWidth width positive within
    f value value hf bounded bounded (by omega) (by omega)
  have second := cost_bound csharp p height (inputWidth+inputWidth+fWidth) inputWidth fWidth width
    positive within f _ value hf firstValue bounded (by omega) (by omega)
  unfold cubeCost
  omega

end Cryptopals.SchoofDivisionTaggedWork
