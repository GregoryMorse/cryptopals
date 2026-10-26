import SchoofNewtonPrecisionWork
import SchoofNewtonInteger

set_option autoImplicit false

/-! Fixed-width canonical arrays, retaining all high zero cells. Unlike
normalized polynomial arrays, equality here needs an explicit width;
this is the boundary between raw Python and padded C# Newton products. -/
namespace Cryptopals.SchoofFixedCanonicalArrays

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofNewtonInteger SchoofNewtonListBridge SchoofNewtonInverse

abbrev cell (values : List Int) (index : Nat) : Int := SchoofPolynomialArithmeticWork.lookup values index

noncomputable def denote (p : Nat) [Fact (Nat.Prime p)] (values : List Int) : Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

def cells (p width : Nat) (value : Nat → Int) : List Int :=
  (List.range width).map (fun index => value index % (p:Int))

theorem cells_length (p width : Nat) (value : Nat → Int) : (cells p width value).length=width := by
  simp only [cells,List.length_map,List.length_range]

theorem cells_canonical (p width : Nat) (positive : 0<p) (value : Nat → Int) : Canonical p (cells p width value) := by
  intro next member
  obtain ⟨index,_,same⟩ := List.mem_map.mp member
  rw [← same]
  exact modulo_cell p positive _

theorem cell_canonical (p : Nat) (positive : 0<p) (values : List Int) (index : Nat) (valid : Canonical p values) :
    Cell p (cell values index) := SchoofPolynomialArithmeticWork.lookup_cell p positive values index valid

theorem coefficient_cell (p : Nat) [Fact (Nat.Prime p)] (values : List Int) (index : Nat) :
    (denote p values).coeff index = (cell values index : ZMod p) := by
  by_cases within : index < values.length
  · rw [denote,fromCoefficients_coeff_in_range _ index (by rw [castCoefficients_length]; exact within),castCoefficients_get p values index within]
    simp only [cell,SchoofPolynomialArithmeticWork.lookup,List.getElem?_eq_getElem within,Option.getD_some,List.get_eq_getElem]
  · rw [denote,fromCoefficients_coeff_outside _ index (by rw [castCoefficients_length]; omega)]
    simp only [cell,SchoofPolynomialArithmeticWork.lookup,List.getElem?_eq_none (by omega : values.length ≤ index),Option.getD_none,Int.cast_zero]

theorem cells_coefficients (p : Nat) [Fact (Nat.Prime p)] (width index : Nat) (value : Nat → Int) :
    (denote p (cells p width value)).coeff index = if index<width then (value index : ZMod p) else 0 := by
  rw [coefficient_cell]
  by_cases within : index<width
  · have inRange : index < (cells p width value).length := by rw [cells_length]; exact within
    simp only [within,↓reduceIte,cell,SchoofPolynomialArithmeticWork.lookup,List.getElem?_eq_getElem inRange,Option.getD_some]
    simp only [cells,List.getElem_map,List.getElem_range,cast_mod]
  · have outside : (cells p width value)[index]? = none := List.getElem?_eq_none (by rw [cells_length]; omega)
    simp only [within,↓reduceIte,cell,SchoofPolynomialArithmeticWork.lookup,outside,Option.getD_none,Int.cast_zero]

theorem fixed_width_unique (p : Nat) [Fact (Nat.Prime p)] (positive : 0<p) (left right : List Int) (sameLength : left.length=right.length)
    (hl : Canonical p left) (hr : Canonical p right) (same : denote p left=denote p right) : left=right := by
  apply List.ext_getElem sameLength
  intro index leftRange rightRange
  have coefficient := congrArg (fun polynomial : Polynomial (ZMod p) => polynomial.coeff index) same
  rw [coefficient_cell,coefficient_cell] at coefficient
  have residues := (ZMod.intCast_eq_intCast_iff' (cell left index) (cell right index) p).mp coefficient
  rw [cell_reduced p _ (cell_canonical p positive left index hl),cell_reduced p _ (cell_canonical p positive right index hr)] at residues
  simpa only [cell,SchoofPolynomialArithmeticWork.lookup,List.getElem?_eq_getElem leftRange,
    List.getElem?_eq_getElem rightRange,Option.getD_some] using residues

theorem cells_truncate (p : Nat) [Fact (Nat.Prime p)] (width : Nat) (value : Nat → Int) (polynomial : Polynomial (ZMod p))
    (agrees : ∀ index < width, (value index : ZMod p)=polynomial.coeff index) :
    denote p (cells p width value)=truncate width polynomial := by
  apply Polynomial.ext
  intro index
  rw [cells_coefficients,truncate_eq_lowCoefficients]
  by_cases within : index<width
  · simpa only [within,↓reduceIte,lowCoefficients,Polynomial.ofFn_coeff_eq_val_of_lt _ within] using agrees index within
  · have outside : width ≤ index := by omega
    simp only [within,↓reduceIte,lowCoefficients,Polynomial.ofFn_coeff_eq_zero_of_ge _ outside]

theorem cells_of_array (p : Nat) [Fact (Nat.Prime p)] (width : Nat) (values : List Int) :
    denote p (cells p width (cell values))=truncate width (denote p values) :=
  cells_truncate p width (cell values) (denote p values) (fun index _ => (coefficient_cell p values index).symm)

theorem padded_canonical (p : Nat) (positive : 0<p) (width : Nat) (values : List Int) (valid : Canonical p values) :
    Canonical p (paddedTake width values) := by
  intro next member
  rcases List.mem_append.mp member with first | padding
  · exact valid next (List.mem_of_mem_take first)
  · have zero := (List.mem_replicate.mp padding).2
    rw [zero]
    exact ⟨le_refl _,by exact_mod_cast positive⟩

theorem padded_denotation (p : Nat) [Fact (Nat.Prime p)] (width : Nat) (values : List Int) :
    denote p (paddedTake width values)=truncate width (denote p values) := by
  rw [denote,cast_paddedTake,fromCoefficients_paddedTake]
  rfl

theorem normalized_padding_eq_cells (p : Nat) [Fact (Nat.Prime p)] (width : Nat) (values : List Int) :
    paddedTake width (normalizeFieldArray p values)=cells p width (cell values) := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  apply fixed_width_unique p positive
  · rw [paddedTake_length,cells_length]
  · exact padded_canonical p positive width _ (normalized_canonical p positive values)
  · exact cells_canonical p width positive _
  · rw [padded_denotation,cells_of_array]
    exact congrArg (truncate width) (normalizeFieldArray_polynomial p values)

theorem map_take_eq_cells (p : Nat) (width : Nat) (values : List Int) (available : width ≤ values.length) :
    reduceIntegerCoefficients p (values.take width)=cells p width (cell values) := by
  apply List.ext_getElem
  · simp only [reduceIntegerCoefficients,List.length_map,List.length_take,cells_length,Nat.min_eq_left available]
  · intro index leftRange rightRange
    have within : index<width := by rw [cells_length] at rightRange; exact rightRange
    have sourceRange : index<values.length := by omega
    simp only [reduceIntegerCoefficients,List.getElem_map,List.getElem_take,cells,List.getElem_map,List.getElem_range,
      cell,SchoofPolynomialArithmeticWork.lookup,List.getElem?_eq_getElem sourceRange,Option.getD_some]

end Cryptopals.SchoofFixedCanonicalArrays
