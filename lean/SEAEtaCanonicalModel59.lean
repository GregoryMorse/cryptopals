import Mathlib.Tactic

set_option autoImplicit false

/-! The canonical short curve with parameter j is reached by a rational
x-coordinate scaling. The y-coordinate may require a square root in an
extension; no base-field isomorphism is asserted when that root is absent.
This reduces the generic source formulas to the two variables (g,j). -/
namespace Cryptopals.SEAEtaCanonicalModel59

variable {F : Type*} [Field F] [NeZero (2 : F)] [NeZero (3 : F)]

def cubicDiscriminant (a b : F) : F := 4*a^3+27*b^2

def jInvariant (a b : F) : F := 1728*4*a^3/cubicDiscriminant a b

def canonicalA (j : F) : F := -3*j/(j-1728)

def canonicalB (j : F) : F := -2*j/(j-1728)

def coordinateScale (a b : F) : F := 2*a/(3*b)

def sourceFourth (a : F) : F := -a/3

def sourceSixth (b : F) : F := -b/2

def sourceDelta (a b : F) : F := (sourceFourth a^3-sourceSixth b^2)/1728

theorem twelve_nonzero : (12 : F) ≠ 0 := by
  have h := mul_ne_zero (pow_ne_zero 2 (NeZero.ne (2 : F))) (NeZero.ne (3 : F))
  convert h using 1
  norm_num

theorem invariant_constant_nonzero : (1728 : F) ≠ 0 := by
  have h := mul_ne_zero (pow_ne_zero 6 (NeZero.ne (2 : F)))
    (pow_ne_zero 3 (NeZero.ne (3 : F)))
  convert h using 1
  norm_num

theorem short_factor_nonzero : (108 : F) ≠ 0 := by
  have h := mul_ne_zero (pow_ne_zero 2 (NeZero.ne (2 : F)))
    (pow_ne_zero 3 (NeZero.ne (3 : F)))
  convert h using 1
  norm_num

theorem source_discriminant (a b : F) :
    sourceDelta a b = -cubicDiscriminant a b/(108*1728) := by
  unfold sourceDelta sourceFourth sourceSixth cubicDiscriminant
  field_simp [NeZero.ne (2 : F), NeZero.ne (3 : F), invariant_constant_nonzero, short_factor_nonzero]
  ring

theorem source_delta_nonzero (a b : F) (smooth : cubicDiscriminant a b ≠ 0) :
    sourceDelta a b ≠ 0 := by
  rw [source_discriminant]
  apply div_ne_zero (neg_ne_zero.mpr smooth)
  exact mul_ne_zero short_factor_nonzero invariant_constant_nonzero

theorem source_j (a b : F) (smooth : cubicDiscriminant a b ≠ 0) :
    sourceFourth a^3/sourceDelta a b = jInvariant a b := by
  rw [source_discriminant]
  unfold sourceFourth jInvariant
  field_simp [smooth, NeZero.ne (3 : F)]
  ring

omit [NeZero (2 : F)] [NeZero (3 : F)] in
theorem j_minus_constant (a b : F) (smooth : cubicDiscriminant a b ≠ 0) :
    jInvariant a b-1728 = -(1728*27*b^2)/cubicDiscriminant a b := by
  unfold jInvariant cubicDiscriminant at *
  field_simp [smooth]
  ring

theorem generic_j_nonzero (a b : F) (smooth : cubicDiscriminant a b ≠ 0) (aNonzero : a ≠ 0) :
    jInvariant a b ≠ 0 := by
  apply div_ne_zero _ smooth
  have four : (4 : F) ≠ 0 := by
    convert pow_ne_zero 2 (NeZero.ne (2 : F)) using 1
    norm_num
  exact mul_ne_zero (mul_ne_zero invariant_constant_nonzero four) (pow_ne_zero _ aNonzero)

theorem generic_j_ne_constant (a b : F) (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0) :
    jInvariant a b ≠ 1728 := by
  apply sub_ne_zero.mp
  rw [j_minus_constant a b smooth]
  apply div_ne_zero (neg_ne_zero.mpr ?_) smooth
  have third : (27 : F) ≠ 0 := by
    convert pow_ne_zero 3 (NeZero.ne (3 : F)) using 1
    norm_num
  exact mul_ne_zero (mul_ne_zero invariant_constant_nonzero third) (pow_ne_zero _ bNonzero)

theorem coordinate_scale_nonzero (a b : F) (aNonzero : a ≠ 0) (bNonzero : b ≠ 0) :
    coordinateScale a b ≠ 0 :=
  div_ne_zero (mul_ne_zero (NeZero.ne (2 : F)) aNonzero)
    (mul_ne_zero (NeZero.ne (3 : F)) bNonzero)

theorem canonical_a_is_scaled (a b : F) (smooth : cubicDiscriminant a b ≠ 0)
    (bNonzero : b ≠ 0) :
    canonicalA (jInvariant a b) = coordinateScale a b ^ 2 * a := by
  unfold canonicalA
  rw [j_minus_constant a b smooth]
  unfold jInvariant coordinateScale
  have third : (27 : F) ≠ 0 := by
    convert pow_ne_zero 3 (NeZero.ne (3 : F)) using 1
    norm_num
  field_simp [smooth, bNonzero, invariant_constant_nonzero, third, NeZero.ne (3 : F)]
  ring

theorem canonical_b_is_scaled (a b : F) (smooth : cubicDiscriminant a b ≠ 0)
    (bNonzero : b ≠ 0) :
    canonicalB (jInvariant a b) = coordinateScale a b ^ 3 * b := by
  unfold canonicalB
  rw [j_minus_constant a b smooth]
  unfold jInvariant coordinateScale
  have third : (27 : F) ≠ 0 := by
    convert pow_ne_zero 3 (NeZero.ne (3 : F)) using 1
    norm_num
  field_simp [smooth, bNonzero, invariant_constant_nonzero, third, NeZero.ne (3 : F)]
  ring

omit [NeZero (2 : F)] [NeZero (3 : F)] in
theorem discriminant_scale (a b c : F) :
    cubicDiscriminant (c^2*a) (c^3*b) = c^6*cubicDiscriminant a b := by
  unfold cubicDiscriminant
  ring

omit [NeZero (2 : F)] [NeZero (3 : F)] in
theorem scaled_curve_smooth (a b c : F) (smooth : cubicDiscriminant a b ≠ 0)
    (nonzero : c ≠ 0) : cubicDiscriminant (c^2*a) (c^3*b) ≠ 0 := by
  rw [discriminant_scale]
  exact mul_ne_zero (pow_ne_zero _ nonzero) smooth

omit [NeZero (2 : F)] [NeZero (3 : F)] in
theorem j_scale (a b c : F) (smooth : cubicDiscriminant a b ≠ 0) (nonzero : c ≠ 0) :
    jInvariant (c^2*a) (c^3*b) = jInvariant a b := by
  unfold jInvariant
  rw [discriminant_scale]
  field_simp [smooth, nonzero]

theorem canonical_curve_smooth (a b : F) (smooth : cubicDiscriminant a b ≠ 0)
    (aNonzero : a ≠ 0) (bNonzero : b ≠ 0) :
    cubicDiscriminant (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b)) ≠ 0 := by
  rw [canonical_a_is_scaled a b smooth bNonzero, canonical_b_is_scaled a b smooth bNonzero]
  exact scaled_curve_smooth a b _ smooth (coordinate_scale_nonzero a b aNonzero bNonzero)

theorem canonical_j (a b : F) (smooth : cubicDiscriminant a b ≠ 0)
    (aNonzero : a ≠ 0) (bNonzero : b ≠ 0) :
    jInvariant (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b)) = jInvariant a b := by
  rw [canonical_a_is_scaled a b smooth bNonzero, canonical_b_is_scaled a b smooth bNonzero]
  exact j_scale a b _ smooth (coordinate_scale_nonzero a b aNonzero bNonzero)

omit [NeZero (2 : F)] [NeZero (3 : F)] in
/-- If u² is the rational coordinate scale, the full curve equation
transports by (x,y) -> (u²*x,u³*y). The square root is explicitly supplied. -/
theorem point_equation_scale (a b x y u : F) (onCurve : y^2=x^3+a*x+b) :
    (u^3*y)^2 = (u^2*x)^3+(u^4*a)*(u^2*x)+u^6*b := by
  linear_combination u^6*onCurve

theorem canonical_point_equation (a b x y u : F) (smooth : cubicDiscriminant a b ≠ 0)
    (bNonzero : b ≠ 0) (root : u^2=coordinateScale a b) (onCurve : y^2=x^3+a*x+b) :
    (u^3*y)^2 = (u^2*x)^3+canonicalA (jInvariant a b)*(u^2*x)+canonicalB (jInvariant a b) := by
  rw [canonical_a_is_scaled a b smooth bNonzero, canonical_b_is_scaled a b smooth bNonzero,
    ← root]
  convert point_equation_scale a b x y u onCurve using 1
  ring

omit [NeZero (2 : F)] [NeZero (3 : F)] in
theorem canonical_discriminant (j : F) (generic : j-1728 ≠ 0) :
    cubicDiscriminant (canonicalA j) (canonicalB j) = -(108*1728*j^2)/(j-1728)^3 := by
  unfold canonicalA canonicalB cubicDiscriminant
  field_simp [generic]
  ring

theorem canonical_model_smooth (j : F) (nonzero : j ≠ 0) (generic : j-1728 ≠ 0) :
    cubicDiscriminant (canonicalA j) (canonicalB j) ≠ 0 := by
  rw [canonical_discriminant j generic]
  exact div_ne_zero (neg_ne_zero.mpr (mul_ne_zero
    (mul_ne_zero short_factor_nonzero invariant_constant_nonzero) (pow_ne_zero _ nonzero)))
    (pow_ne_zero _ generic)

theorem canonical_model_j (j : F) (nonzero : j ≠ 0) (generic : j-1728 ≠ 0) :
    jInvariant (canonicalA j) (canonicalB j) = j := by
  unfold jInvariant
  rw [canonical_discriminant j generic]
  unfold canonicalA
  field_simp [generic, nonzero, short_factor_nonzero, invariant_constant_nonzero]
  ring

theorem canonical_source_weights (j : F) (generic : j-1728 ≠ 0) :
    sourceFourth (canonicalA j) = j/(j-1728) ∧ sourceSixth (canonicalB j) = j/(j-1728) := by
  constructor
  · unfold sourceFourth canonicalA
    field_simp [generic, NeZero.ne (3 : F)]
  · unfold sourceSixth canonicalB
    field_simp [generic, NeZero.ne (2 : F)]

/-- In the canonical model the source's normalized E4 and E6 coincide,
so the source's j_dot expression is exactly -j, without an analytic scale. -/
theorem canonical_native_j_dot (j : F) (nonzero : j ≠ 0) (generic : j-1728 ≠ 0) :
    -(sourceFourth (canonicalA j)) * sourceFourth (canonicalA j) * sourceSixth (canonicalB j) /
        sourceDelta (canonicalA j) (canonicalB j) = -j := by
  have weights := canonical_source_weights j generic
  have ratio := source_j (canonicalA j) (canonicalB j) (canonical_model_smooth j nonzero generic)
  rw [canonical_model_j j nonzero generic, weights.1] at ratio
  rw [weights.1, weights.2]
  calc
    _ = -((j/(j-1728))^3/sourceDelta (canonicalA j) (canonicalB j)) := by ring
    _ = -j := congrArg Neg.neg ratio

end Cryptopals.SEAEtaCanonicalModel59
