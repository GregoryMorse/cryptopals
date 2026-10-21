import SchoofPsi5SquareIdentity
import SchoofPsi5GroupLaw
import SchoofPsi5Published
import SchoofFrobeniusMatrix

/-! Field algebra carrying the checked quotient identities to the
    geometric tangent-and-chord doubling coordinates. -/
namespace Cryptopals.SchoofPsi5SquarePoint

set_option maxHeartbeats 0

private abbrev field : Nat := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

theorem published_y_frobenius_square
    {K : Type*} [CommMonoid K] (y : K) :
    y ^ (field * field) =
      y * (y ^ 2) ^ ((field * field - 1) / 2) := by
  rw [show field * field =
      2 * ((field * field - 1) / 2) + 1 by decide,
    pow_add, pow_one, pow_mul]
  ac_rfl

theorem published_source_psi_five_represents_classical :
    Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofPsi5SquareCompute.initial ++ [5])) =
      (Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).preΨ (5 : ℤ) := by
  rw [Cryptopals.SchoofPsi5Initial.classical_psi5_coefficients]
  unfold Cryptopals.SchoofPsi5SquareCompute.initial
  congr 1

theorem normalized_source_root_of_classical
    {K : Type*} [Field K] [Algebra (ZMod field) K] (x : K)
    (root : ((((Cryptopals.SchoofTorsionRing.shortCurve
      (-95051 : ZMod field) (11279326 : ZMod field)).preΨ
        (5 : ℤ)).map (algebraMap (ZMod field) K)).eval x = 0)) :
    (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (Cryptopals.SchoofPsi5SquareCompute.initial ++ [5])
          Cryptopals.SchoofPsi5SquareCompute.inverseLead))).eval₂
            (algebraMap (ZMod field) K) x = 0 := by
  have source :
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          (Cryptopals.SchoofPsi5SquareCompute.initial ++ [5]))).eval₂
            (algebraMap (ZMod field) K) x = 0 := by
    rw [published_source_psi_five_represents_classical]
    simpa only [Polynomial.eval₂_eq_eval_map] using root
  rw [Cryptopals.SchoofIntBridge.normalized_polynomial_is_scaled,
    Polynomial.eval₂_mul, source, zero_mul]

theorem normalized_source_root_of_five_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 5 • (WeierstrassCurve.Affine.Point.some x y point) = 0) :
    (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (Cryptopals.SchoofPsi5SquareCompute.initial ++ [5])
          Cryptopals.SchoofPsi5SquareCompute.inverseLead))).eval₂
            (algebraMap (ZMod field) K) x = 0 := by
  let hom := algebraMap (ZMod field) K
  have ha : hom (-95051 : ZMod field) = ((-95051 : ℤ) : K) := by
    simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have hb : hom (11279326 : ZMod field) = ((11279326 : ℤ) : K) := by
    simpa only [Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  have integerRoot :=
    Cryptopals.SchoofPsi5GroupLaw.five_torsion_implies_psi5_root
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)
      x y point twoNonzero killed
  have curveMap :
      (Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).map hom =
      Cryptopals.SchoofTorsionRing.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) := by
    ext <;> simp [Cryptopals.SchoofTorsionRing.shortCurve, ha, hb]
  have psiMap :
      ((Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).preΨ
          (5 : ℤ)).map hom =
      (Cryptopals.SchoofTorsionRing.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).preΨ
          (5 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have classicalRoot :
      ((((Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).preΨ
          (5 : ℤ)).map hom)).eval x = 0 := by
    rw [psiMap]
    exact integerRoot
  exact normalized_source_root_of_classical x classicalRoot

theorem curve_cubic_denotation
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K) :
    Cryptopals.SchoofPsi5SquareCompute.denote hom x
      Cryptopals.SchoofPsi5SquareIdentity.curveCubic =
        x ^ 3 + hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field) := by
  have coefficient :
      (233970423115425145524320034830161922882 : ZMod field) =
        (-95051 : ZMod field) := by decide
  simp [Cryptopals.SchoofPsi5SquareCompute.denote,
    Cryptopals.SchoofPsi5SquareIdentity.curveCubic,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty,
    coefficient, map_ofNat]
  ring

theorem slope_numerator_denotation
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K) :
    Cryptopals.SchoofPsi5SquareCompute.denote hom x
      Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator =
        3 * x ^ 2 + hom (-95051 : ZMod field) := by
  have coefficient :
      (233970423115425145524320034830161922882 : ZMod field) =
        (-95051 : ZMod field) := by decide
  simp [Cryptopals.SchoofPsi5SquareCompute.denote,
    Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty,
    coefficient, map_ofNat]
  ring

private theorem denote_four
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K) :
    Cryptopals.SchoofPsi5SquareCompute.denote hom x [4] = 4 := by
  simp [Cryptopals.SchoofPsi5SquareCompute.denote,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty, map_ofNat]

private theorem denote_twelve
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K) :
    Cryptopals.SchoofPsi5SquareCompute.denote hom x [12] = 12 := by
  simp [Cryptopals.SchoofPsi5SquareCompute.denote,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty, map_ofNat]

theorem denominator_denotation
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K) :
    Cryptopals.SchoofPsi5SquareCompute.denote hom x
      Cryptopals.SchoofPsi5SquareIdentity.denominator =
        4 * Cryptopals.SchoofPsi5SquareCompute.denote hom x
          Cryptopals.SchoofPsi5SquareIdentity.curveCubic := by
  let ev := Cryptopals.SchoofPsi5SquareCompute.denote hom x
  calc
    ev Cryptopals.SchoofPsi5SquareIdentity.denominator =
        ev (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
          field [4] Cryptopals.SchoofPsi5SquareIdentity.curveCubic) := by
      rw [Cryptopals.SchoofPsi5SquareIdentity.denominator_source_formula]
    _ = ev [4] * ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic :=
      Cryptopals.SchoofPsi5SquareCompute.denote_source_mul hom x _ _
    _ = 4 * ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic := by
      have hfour : ev [4] = 4 := denote_four hom x
      rw [hfour]

theorem psi_three_denotation
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K) :
    Cryptopals.SchoofPsi5SquareCompute.denote hom x
      Cryptopals.SchoofPsi5SquareIdentity.psiThree =
        12 * x *
          Cryptopals.SchoofPsi5SquareCompute.denote hom x
            Cryptopals.SchoofPsi5SquareIdentity.curveCubic -
        (Cryptopals.SchoofPsi5SquareCompute.denote hom x
          Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator) ^ 2 := by
  let ev := Cryptopals.SchoofPsi5SquareCompute.denote hom x
  calc
    ev Cryptopals.SchoofPsi5SquareIdentity.psiThree =
        ev (Cryptopals.SchoofIntBridge.sourceIntegerAdd field
          (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field [12]
            (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
              field [0, 1] Cryptopals.SchoofPsi5SquareIdentity.curveCubic))
          (Cryptopals.SchoofIntBridge.sourceIntegerNeg field
            (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field
              Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator
              Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator))) := by
      rw [Cryptopals.SchoofPsi5SquareIdentity.psi_three_source_formula]
    _ = ev [12] * (ev [0, 1] *
          ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic) -
        ev Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator *
          ev Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator := by
      dsimp only [ev]
      rw [Cryptopals.SchoofPsi5SquareCompute.denote_source_add,
        Cryptopals.SchoofPsi5SquareCompute.denote_source_mul,
        Cryptopals.SchoofPsi5SquareCompute.denote_source_mul,
        Cryptopals.SchoofPsi5SquareCompute.denote_source_neg,
        Cryptopals.SchoofPsi5SquareCompute.denote_source_mul]
      ring
    _ = 12 * x * ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic -
        (ev Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator) ^ 2 := by
      have htwelve : ev [12] = 12 := denote_twelve hom x
      have hx : ev [0, 1] = x :=
        Cryptopals.SchoofPsi5SquareCompute.denote_x hom x
      rw [htwelve, hx]
      ring

theorem doubling_coordinates_of_cross_products
    {K : Type*} [Field K] (x y n psiThree denominator
      powerX powerYRatio : K)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (denominator_eq : denominator = 4 * y ^ 2)
    (psiThree_eq : psiThree = 12 * x * y ^ 2 - n ^ 2)
    (x_cross : denominator * powerX = x * denominator - psiThree)
    (y_cross : denominator ^ 2 * powerYRatio =
      2 * n * psiThree - denominator ^ 2) :
    let slope := n / (2 * y)
    let doubleX := slope ^ 2 - 2 * x
    powerX = doubleX ∧
      y * powerYRatio = slope * (x - doubleX) - y := by
  let slope := n / (2 * y)
  let doubleX := slope ^ 2 - 2 * x
  have fourNonzero : (4 : K) ≠ 0 := by
    have four : (4 : K) = 2 * 2 := by ring
    rw [four]
    exact mul_ne_zero twoNonzero twoNonzero
  have denominatorNonzero : denominator ≠ 0 := by
    rw [denominator_eq]
    exact mul_ne_zero fourNonzero (pow_ne_zero 2 yNonzero)
  have expectedX : denominator * doubleX =
      x * denominator - psiThree := by
    rw [denominator_eq, psiThree_eq]
    dsimp [doubleX, slope]
    field_simp [twoNonzero, yNonzero]
    ring
  have xResult : powerX = doubleX := by
    apply mul_left_cancel₀ denominatorNonzero
    exact x_cross.trans expectedX.symm
  have expectedY : denominator ^ 2 *
      (slope * (x - doubleX) - y) =
      y * (2 * n * psiThree - denominator ^ 2) := by
    rw [denominator_eq, psiThree_eq]
    dsimp [doubleX, slope]
    field_simp [twoNonzero, yNonzero]
    ring
  refine ⟨xResult, ?_⟩
  apply mul_left_cancel₀ (pow_ne_zero 2 denominatorNonzero)
  calc
    denominator ^ 2 * (y * powerYRatio) =
        y * (denominator ^ 2 * powerYRatio) := by ring
    _ = y * (2 * n * psiThree - denominator ^ 2) := by rw [y_cross]
    _ = denominator ^ 2 * (slope * (x - doubleX) - y) := expectedY.symm

/-- The published psi-five quotient certificate identifies both coordinate
    powers with the ordinary geometric doubling formula at every finite
    five-division root. In particular, the y-coordinate sign is fixed. -/
theorem frobenius_square_coordinates_of_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (Cryptopals.SchoofPsi5SquareCompute.initial ++ [5])
          Cryptopals.SchoofPsi5SquareCompute.inverseLead))).eval₂ hom x = 0)
    (curve : y ^ 2 = x ^ 3 +
      hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    let slope := (3 * x ^ 2 + hom (-95051 : ZMod field)) / (2 * y)
    let doubleX := slope ^ 2 - 2 * x
    x ^ (field * field) = doubleX ∧
      y ^ (field * field) = slope * (x - doubleX) - y := by
  let ev := Cryptopals.SchoofPsi5SquareCompute.denote hom x
  have fEq : ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic =
      y ^ 2 := by
    have h := curve_cubic_denotation hom x
    change ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field) at h
    exact h.trans curve.symm
  have nEq : ev Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator =
      3 * x ^ 2 + hom (-95051 : ZMod field) :=
    slope_numerator_denotation hom x
  have dEq : ev Cryptopals.SchoofPsi5SquareIdentity.denominator =
      4 * y ^ 2 := by
    have h := denominator_denotation hom x
    change ev Cryptopals.SchoofPsi5SquareIdentity.denominator =
      4 * ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic at h
    rw [fEq] at h
    exact h
  have psiEq : ev Cryptopals.SchoofPsi5SquareIdentity.psiThree =
      12 * x * y ^ 2 -
        (ev Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator) ^ 2 := by
    have h := psi_three_denotation hom x
    change ev Cryptopals.SchoofPsi5SquareIdentity.psiThree =
      12 * x * ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic -
        (ev Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator) ^ 2 at h
    rw [fEq] at h
    exact h
  obtain ⟨xCross, yCross⟩ :=
    Cryptopals.SchoofPsi5SquareIdentity.published_frobenius_square_quotient
      hom x root
  change ev Cryptopals.SchoofPsi5SquareIdentity.denominator *
      x ^ (field * field) =
        x * ev Cryptopals.SchoofPsi5SquareIdentity.denominator -
          ev Cryptopals.SchoofPsi5SquareIdentity.psiThree at xCross
  change ev Cryptopals.SchoofPsi5SquareIdentity.denominator ^ 2 *
      (ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic) ^
        ((field * field - 1) / 2) =
        2 * ev Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator *
          ev Cryptopals.SchoofPsi5SquareIdentity.psiThree -
        ev Cryptopals.SchoofPsi5SquareIdentity.denominator ^ 2 at yCross
  let n := ev Cryptopals.SchoofPsi5SquareIdentity.slopeNumerator
  let psiThree := ev Cryptopals.SchoofPsi5SquareIdentity.psiThree
  let denominator := ev Cryptopals.SchoofPsi5SquareIdentity.denominator
  have result := doubling_coordinates_of_cross_products
    x y n psiThree denominator (x ^ (field * field))
    ((ev Cryptopals.SchoofPsi5SquareIdentity.curveCubic) ^
      ((field * field - 1) / 2))
    twoNonzero yNonzero dEq psiEq xCross yCross
  dsimp only at result ⊢
  dsimp only [n] at result
  rw [nEq] at result
  refine ⟨result.1, ?_⟩
  rw [published_y_frobenius_square, ← fEq]
  exact result.2

theorem frobenius_square_eq_double_five_torsion_some
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (killed : 5 • (WeierstrassCurve.Affine.Point.some x y point) = 0) :
    let P := WeierstrassCurve.Affine.Point.some x y point
    (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) (-95051) 11279326 field)
      ((Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) (-95051) 11279326 field) P) = 2 • P := by
  let hom := algebraMap (ZMod field) K
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  let P := WeierstrassCurve.Affine.Point.some x y point
  have twoNonzero : (2 : K) ≠ 0 :=
    Cryptopals.SchoofPsi5Published.published_two_nonzero
  have yNonzero : y ≠ 0 :=
    Cryptopals.SchoofPsi5GroupLaw.five_torsion_nonvertical
      a b x y point killed
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := point.1
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve, a, b] using h
  have ha : hom (-95051 : ZMod field) = a := by
    change hom (-95051 : ZMod field) = ((-95051 : ℤ) : K)
    simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have hb : hom (11279326 : ZMod field) = b := by
    change hom (11279326 : ZMod field) = ((11279326 : ℤ) : K)
    simpa only [Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  have normalizedRoot := normalized_source_root_of_five_torsion
    x y point twoNonzero killed
  have curveBase : y ^ 2 = x ^ 3 +
      hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field) := by
    rw [ha, hb]
    exact curve
  obtain ⟨coordinateX, coordinateY⟩ :=
    frobenius_square_coordinates_of_root
      hom x y normalizedRoot curveBase twoNonzero yNonzero
  let slope := (3 * x ^ 2 + a) / (2 * y)
  let u := slope ^ 2 - 2 * x
  let v := slope * (x - u) - y
  have coordinateX' : x ^ (field * field) = u := by
    simpa only [ha, slope, u] using coordinateX
  have coordinateY' : y ^ (field * field) = v := by
    simpa only [ha, slope, u, v] using coordinateY
  let frobenius :=
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) (-95051) 11279326 field
  obtain ⟨firstProof, first⟩ :=
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
      (K := K) (-95051) 11279326 field x y point
  obtain ⟨secondProof, second⟩ :=
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
      (K := K) (-95051) 11279326 field
      (x ^ field) (y ^ field) firstProof
  have twiceFrobenius : frobenius (frobenius P) =
      WeierstrassCurve.Affine.Point.some
        ((x ^ field) ^ field) ((y ^ field) ^ field) secondProof := by
    rw [first, second]
  have twiceAffine :
      Cryptopals.SchoofProjectiveGroup.groupAffine a b
        (frobenius (frobenius P)) = some (u, v) := by
    rw [twiceFrobenius]
    simp only [Cryptopals.SchoofProjectiveGroup.groupAffine,
      ← pow_mul, coordinateX', coordinateY']
  have doubleAffine :
      Cryptopals.SchoofProjectiveGroup.groupAffine a b (P + P) =
        some (u, v) := by
    simpa [P, a, b, u, v, slope] using
      Cryptopals.SchoofProjectiveGroup.group_double_nonvertical
        a b x y point twoNonzero yNonzero
  have pointEqual : frobenius (frobenius P) = P + P :=
    Cryptopals.SchoofProjectiveGroup.groupAffine_injective a b
      (twiceAffine.trans doubleAffine.symm)
  simpa only [P, frobenius, two_nsmul] using pointEqual

theorem frobenius_square_on_published_five_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 5) :
    (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      field (-95051) 11279326 5)
      ((Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        field (-95051) 11279326 5) point) = 2 • point := by
  apply Subtype.ext
  change
    (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) (-95051) 11279326 field)
      ((Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) (-95051) 11279326 field) point) =
      2 • (point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point)
  have killed : 5 • (point :
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point) = 0 :=
    AddSubgroup.torsionBy.nsmul_iff.mp point.property
  rcases point with ⟨point, property⟩
  cases point with
  | zero =>
      simp only [← WeierstrassCurve.Affine.Point.zero_def]
      rw [map_zero, map_zero, nsmul_zero]
  | some x y proof =>
      change 5 • (WeierstrassCurve.Affine.Point.some x y proof) = 0 at killed
      exact frobenius_square_eq_double_five_torsion_some
        x y proof killed

end Cryptopals.SchoofPsi5SquarePoint
