import SchoofTrimWork
import SchoofCoefficientBitBudget

set_option autoImplicit false

/-! Canonical state preservation and sharp pre-modulo operand bounds.
All raw subtraction values have absolute value strictly below p^2. -/
namespace Cryptopals.SchoofCanonicalCoefficients

open SchoofIntBridge

def Cell (p : Nat) (value : Int) : Prop := 0 ≤ value ∧ value < p
def Canonical (p : Nat) (values : List Int) : Prop := ∀ value ∈ values, Cell p value

theorem cell_nat_abs (p : Nat) (value : Int) (valid : Cell p value) : value.natAbs < p := by
  have same : (value.natAbs : Int) = value := by rw [Int.natCast_natAbs,abs_of_nonneg valid.1]
  exact_mod_cast (show (value.natAbs : Int) < p by rw [same]; exact valid.2)

theorem modulo_cell (p : Nat) (positive : 0 < p) (value : Int) : Cell p (value % (p:Int)) :=
  ⟨Int.emod_nonneg _ (by omega),Int.emod_lt_of_pos _ (by omega)⟩

theorem cell_reduced (p : Nat) (value : Int) (valid : Cell p value) : value % (p:Int) = value :=
  Int.emod_eq_of_lt valid.1 valid.2

theorem canonical_iff_reduced (p : Nat) (positive : 0 < p) (values : List Int) :
    Canonical p values ↔ ∀ value ∈ values, value % (p:Int) = value := by
  constructor
  · intro valid value member
    exact cell_reduced p value (valid value member)
  · intro reduced value member
    rw [← reduced value member]
    exact modulo_cell p positive value

theorem normalized_canonical (p : Nat) (positive : 0 < p) (values : List Int) :
    Canonical p (normalizeFieldArray p values) := by
  apply (canonical_iff_reduced p positive _).mpr
  exact trimIntegerHighZeros_preserves_reduced p _ (reduceIntegerCoefficients_reduced p values)

theorem mapped_canonical (p : Nat) (positive : 0 < p) (values : List Int) :
    Canonical p (reduceIntegerCoefficients p values) :=
  (canonical_iff_reduced p positive _).mpr (reduceIntegerCoefficients_reduced p values)

theorem trim_canonical (p : Nat) (values : List Int) (valid : Canonical p values) :
    Canonical p (trimIntegerHighZeros values) :=
  fun value member => valid value (trimIntegerHighZeros_mem values value member)

theorem take_canonical (p : Nat) (values : List Int) (count : Nat) (valid : Canonical p values) :
    Canonical p (values.take count) :=
  fun value member => valid value (List.mem_of_mem_take member)

theorem get_cell (p : Nat) (values : List Int) (index : Nat) (within : index < values.length)
    (valid : Canonical p values) : Cell p (values.get ⟨index,within⟩) := by
  exact valid _ (List.get_mem _ _)

theorem row_canonical (p : Nat) (positive : 0 < p) (values coefficients : List Int)
    (start : Nat) (lead : Int) (fits : start + coefficients.length ≤ values.length)
    (valid : Canonical p values) : Canonical p (subtractIntegerRow p values coefficients start lead fits) :=
  (canonical_iff_reduced p positive _).mpr
    (subtractIntegerRow_preserves_reduced p values coefficients start lead fits
      ((canonical_iff_reduced p positive values).mp valid))

theorem row_prefix_canonical (p : Nat) (positive : 0 < p) (values coefficients : List Int)
    (start count : Nat) (lead : Int) (fits : start + coefficients.length ≤ values.length)
    (valid : Canonical p values) : Canonical p
      (subtractIntegerRow p values (coefficients.take count) start lead (by simp only [List.length_take]; omega)) :=
  row_canonical p positive values (coefficients.take count) start lead _ valid

theorem product_small (p : Nat) (positive : 0 < p) (left right : Int)
    (hl : Cell p left) (hr : Cell p right) : (left*right).natAbs < p^2 := by
  have l := cell_nat_abs p left hl
  have r := cell_nat_abs p right hr
  rw [Int.natAbs_mul,pow_two]
  exact (Nat.mul_le_mul_left left.natAbs r.le).trans_lt (Nat.mul_lt_mul_of_pos_right l positive)

theorem subtraction_small (p : Nat) (positive : 0 < p) (value lead coefficient : Int)
    (hv : Cell p value) (hl : Cell p lead) (hc : Cell p coefficient) :
    (value-lead*coefficient).natAbs < p^2 := by
  have product := product_small p positive lead coefficient hl hc
  have nonnegative : 0 ≤ lead*coefficient := mul_nonneg hl.1 hc.1
  have pSquare : p ≤ p^2 := by have multiplied := Nat.mul_le_mul_right p positive; nlinarith
  have pInt : (lead*coefficient:Int) < (p^2:Nat) := by
    have absolute : |lead*coefficient| < (p^2:Nat) := by
      rw [← Int.natCast_natAbs]
      exact_mod_cast product
    exact lt_of_le_of_lt (le_abs_self _) absolute
  have bound : |value-lead*coefficient| < (p^2:Nat) := by
    obtain ⟨valueNonnegative,valueSmall⟩ := hv
    rw [abs_lt]
    constructor <;> omega
  rw [← Int.natCast_natAbs] at bound
  exact_mod_cast bound

theorem operand_bits (p bits : Nat) (positive : 0 < p) (within : p < 2^bits)
    (value lead coefficient : Int) (hv : Cell p value) (hl : Cell p lead) (hc : Cell p coefficient) :
    value.natAbs.size ≤ bits ∧ lead.natAbs.size ≤ bits ∧ coefficient.natAbs.size ≤ bits ∧
      (lead*coefficient).natAbs.size ≤ 2*bits ∧ (value-lead*coefficient).natAbs.size ≤ 2*bits := by
  have square : p^2 < 2^(2*bits) := by
    simpa only [pow_two,← pow_add,two_mul] using
      SchoofCoefficientBitBudget.multiply_strict_bounds p p bits bits within within
  exact ⟨Nat.size_le.mpr ((cell_nat_abs p value hv).trans within),
    Nat.size_le.mpr ((cell_nat_abs p lead hl).trans within),
    Nat.size_le.mpr ((cell_nat_abs p coefficient hc).trans within),
    Nat.size_le.mpr ((product_small p positive lead coefficient hl hc).trans square),
    Nat.size_le.mpr ((subtraction_small p positive value lead coefficient hv hl hc).trans square)⟩

end Cryptopals.SchoofCanonicalCoefficients
