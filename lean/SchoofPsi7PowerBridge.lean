import SchoofPsi7PowerStages
import SchoofPsi7Published

/-! Interpret the kernel-checked polynomial power ladders at any root of
    the published curve's *classical* seventh division polynomial. -/
namespace Cryptopals.SchoofPsi7PowerBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_psi7_represents_classical :
    Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofPsi7PowerCompute.initial ++ [7])) =
      W.preΨ (7 : ℤ) := by
  have coefficients :
      Cryptopals.SchoofPsi7PowerCompute.initial ++ [7] =
        Cryptopals.SchoofPsi7PublishedData.coefficients := by decide
  rw [coefficients]
  exact Cryptopals.SchoofPsi7Published.published_psi7_represents_classical

theorem normalized_source_root_of_classical
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0) :
    (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (Cryptopals.SchoofPsi7PowerCompute.initial ++ [7])
            Cryptopals.SchoofPsi7PowerCompute.inverseLead))).eval₂ hom x = 0 := by
  have source :
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          (Cryptopals.SchoofPsi7PowerCompute.initial ++ [7]))).eval₂ hom x = 0 := by
    rw [source_psi7_represents_classical]
    simpa only [Polynomial.eval₂_eq_eval_map] using root
  rw [Cryptopals.SchoofIntBridge.normalized_polynomial_is_scaled,
    Polynomial.eval₂_mul, source, zero_mul]

theorem cubic_denotation
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K) :
    Cryptopals.SchoofPsi7PowerCompute.denote hom x
      [11279326, -95051, 0, 1] =
        x ^ 3 + hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field) := by
  simp [Cryptopals.SchoofPsi7PowerCompute.denote,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty,
    map_ofNat]
  ring

/-- The source x-coordinate remainder is the actual Frobenius power at
    every classical seventh-division root, not merely in the Python ring. -/
theorem x_frobenius_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi7PowerCompute.denote hom x
      Cryptopals.SchoofPsi7XStage22.value2 = x ^ field := by
  have normalized := normalized_source_root_of_classical hom x root
  exact Cryptopals.SchoofPsi7PowerStages.x_ladder
    (Cryptopals.SchoofPsi7PowerCompute.denote hom x) x
    (fun left right =>
      Cryptopals.SchoofPsi7PowerCompute.mulMod_at_root
        hom x left right normalized)
    (Cryptopals.SchoofPsi7PowerCompute.denote_x hom x)

/-- The source cubic remainder supplies the y-coordinate multiplier
    `(x³ + ax + b)^((p-1)/2)` at every seventh-division root. -/
theorem yratio_frobenius_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi7PowerCompute.denote hom x
      Cryptopals.SchoofPsi7YRatioStage21.value8 =
        (x ^ 3 + hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field)) ^ ((field - 1) / 2) := by
  have normalized := normalized_source_root_of_classical hom x root
  exact Cryptopals.SchoofPsi7PowerStages.yratio_ladder
    (Cryptopals.SchoofPsi7PowerCompute.denote hom x)
    (x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
    (fun left right =>
      Cryptopals.SchoofPsi7PowerCompute.mulMod_at_root
        hom x left right normalized)
    (cubic_denotation hom x)

theorem y_frobenius_power
    {K : Type*} [CommMonoid K] (y : K) :
    y ^ field = y * (y ^ 2) ^ ((field - 1) / 2) := by
  rw [show field = 2 * ((field - 1) / 2) + 1 by decide,
    pow_add, pow_one, pow_mul]
  ac_rfl

/-- Both generated remainders are the actual coordinate powers of
    Frobenius at any finite point above a seventh-division root. -/
theorem frobenius_coordinates_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    Cryptopals.SchoofPsi7PowerCompute.denote hom x
        Cryptopals.SchoofPsi7XStage22.value2 = x ^ field ∧
      y * Cryptopals.SchoofPsi7PowerCompute.denote hom x
        Cryptopals.SchoofPsi7YRatioStage21.value8 = y ^ field := by
  refine ⟨x_frobenius_at_classical_root hom x root, ?_⟩
  rw [yratio_frobenius_at_classical_root hom x root, ← curve]
  exact (y_frobenius_power y).symm

/-- The classical-root premise above is discharged for every finite,
    nonsingular seven-torsion point of the published curve. -/
theorem published_seven_torsion_root_and_curve
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (killed : 7 • WeierstrassCurve.Affine.Point.some x y point = 0) :
    let hom := algebraMap (ZMod field) K
    ((W.preΨ (7 : ℤ)).map hom).eval x = 0 ∧
      y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field) := by
  let hom := algebraMap (ZMod field) K
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  have ha : hom (-95051 : ZMod field) = a := by
    change hom (-95051 : ZMod field) = ((-95051 : ℤ) : K)
    simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have hb : hom (11279326 : ZMod field) = b := by
    change hom (11279326 : ZMod field) = ((11279326 : ℤ) : K)
    simpa only [Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  have curveMap : W.map hom =
      Cryptopals.SchoofTorsionRing.shortCurve a b := by
    ext <;> simp [W, Cryptopals.SchoofTorsionRing.shortCurve, ha, hb]
  have psiMap : (W.preΨ (7 : ℤ)).map hom =
      (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (7 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have twoNonzero : (2 : K) ≠ 0 :=
    Cryptopals.SchoofPsi5Published.published_two_nonzero
  have classicalRoot :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (7 : ℤ)).eval x = 0 := by
    have root :=
      (Cryptopals.SchoofPsi7Exceptional.psi7_root_iff_seven_torsion
        a b x y point twoNonzero).mpr killed
    simpa [Cryptopals.QuadraticTwistCount.shortCurve,
      Cryptopals.SchoofTorsionRing.shortCurve, a, b] using root
  have root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0 := by
    rw [psiMap]
    exact classicalRoot
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := point.1
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve, a, b] using h
  have curveBase : y ^ 2 = x ^ 3 +
      hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field) := by
    rw [ha, hb]
    exact curve
  exact ⟨root, curveBase⟩

/-- The kernel-checked source arrays are the first Frobenius coordinates
    of every finite seven-torsion point on the published curve. -/
theorem frobenius_coordinates_on_seven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (killed : 7 • WeierstrassCurve.Affine.Point.some x y point = 0) :
    let hom := algebraMap (ZMod field) K
    Cryptopals.SchoofPsi7PowerCompute.denote hom x
        Cryptopals.SchoofPsi7XStage22.value2 = x ^ field ∧
      y * Cryptopals.SchoofPsi7PowerCompute.denote hom x
        Cryptopals.SchoofPsi7YRatioStage21.value8 = y ^ field := by
  let hom := algebraMap (ZMod field) K
  obtain ⟨root, curve⟩ :=
    published_seven_torsion_root_and_curve x y point killed
  exact frobenius_coordinates_at_classical_root hom x y root curve

end Cryptopals.SchoofPsi7PowerBridge
