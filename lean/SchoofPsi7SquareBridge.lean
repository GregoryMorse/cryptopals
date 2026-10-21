import SchoofPsi7ScanCross

/-! Interpret the independently kernel-checked second Frobenius power
    ladders at every root of the published seventh division polynomial. -/
namespace Cryptopals.SchoofPsi7SquareBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

/-- The second x-power ladder computes the actual `x^(p²)` at every
    classical seventh-division root. -/
theorem x_square_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi7PowerCompute.denote hom x
      Cryptopals.SchoofPsi7XSquareStage22.value2 =
        x ^ (field * field) := by
  have normalized :=
    Cryptopals.SchoofPsi7PowerBridge.normalized_source_root_of_classical
      hom x root
  have baseArray :
      Cryptopals.SchoofPsi7XSquareStage0.value0 =
        Cryptopals.SchoofPsi7XStage22.value2 := by decide
  have baseMeaning :
      Cryptopals.SchoofPsi7PowerCompute.denote hom x
        Cryptopals.SchoofPsi7XSquareStage0.value0 = x ^ field := by
    rw [baseArray]
    exact Cryptopals.SchoofPsi7PowerBridge.x_frobenius_at_classical_root
      hom x root
  have ladder := Cryptopals.SchoofPsi7PowerStages.xsquare_ladder
    (Cryptopals.SchoofPsi7PowerCompute.denote hom x) (x ^ field)
    (fun left right =>
      Cryptopals.SchoofPsi7PowerCompute.mulMod_at_root
        hom x left right normalized)
    (by simpa only [Cryptopals.SchoofPsi7XSquareStage0.value0]
      using baseMeaning)
  simpa only [pow_mul] using ladder

/-- The second y-ratio ladder computes the `p`-th power of the checked
    first y multiplier. -/
theorem y_conjugate_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi7PowerCompute.denote hom x
      Cryptopals.SchoofPsi7YConjugateStage22.value2 =
        (Cryptopals.SchoofPsi7PowerCompute.denote hom x
          Cryptopals.SchoofPsi7YRatioStage21.value8) ^ field := by
  have normalized :=
    Cryptopals.SchoofPsi7PowerBridge.normalized_source_root_of_classical
      hom x root
  have baseArray :
      Cryptopals.SchoofPsi7YConjugateStage0.value0 =
        Cryptopals.SchoofPsi7YRatioStage21.value8 := by decide
  have baseMeaning :
      Cryptopals.SchoofPsi7PowerCompute.denote hom x
        Cryptopals.SchoofPsi7YConjugateStage0.value0 =
          Cryptopals.SchoofPsi7PowerCompute.denote hom x
            Cryptopals.SchoofPsi7YRatioStage21.value8 := by
    rw [baseArray]
  exact Cryptopals.SchoofPsi7PowerStages.yconjugate_ladder
    (Cryptopals.SchoofPsi7PowerCompute.denote hom x)
    (Cryptopals.SchoofPsi7PowerCompute.denote hom x
      Cryptopals.SchoofPsi7YRatioStage21.value8)
    (fun left right =>
      Cryptopals.SchoofPsi7PowerCompute.mulMod_at_root
        hom x left right normalized)
    (by simpa only [Cryptopals.SchoofPsi7YConjugateStage0.value0]
      using baseMeaning)

/-- The precise x-array used by the Python trace scan is now connected
    to geometric Frobenius squared. -/
theorem scan_second_x_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi7PowerCompute.denote hom x
      Cryptopals.SchoofPsi7ScanData.secondX = x ^ (field * field) := by
  rw [Cryptopals.SchoofPsi7ScanCross.second_x_matches_checked_ladder]
  exact x_square_at_classical_root hom x root

/-- The precise y-multiplier array used by the Python trace scan gives
    the actual second Frobenius y-coordinate. -/
theorem scan_second_y_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    y * Cryptopals.SchoofPsi7PowerCompute.denote hom x
      Cryptopals.SchoofPsi7ScanData.secondYRatio =
        y ^ (field * field) := by
  let h := Cryptopals.SchoofPsi7PowerCompute.denote hom x
    Cryptopals.SchoofPsi7YRatioStage21.value8
  have normalized :=
    Cryptopals.SchoofPsi7PowerBridge.normalized_source_root_of_classical
      hom x root
  have multiplier :
      Cryptopals.SchoofPsi7PowerCompute.denote hom x
        Cryptopals.SchoofPsi7ScanData.secondYRatio =
          h * h ^ field := by
    rw [← Cryptopals.SchoofPsi7ScanCross.second_yratio_matches_checked_ladders,
      Cryptopals.SchoofPsi7PowerCompute.mulMod_at_root
        hom x _ _ normalized,
      y_conjugate_at_classical_root hom x root]
  have first : y * h = y ^ field :=
    (Cryptopals.SchoofPsi7PowerBridge.frobenius_coordinates_at_classical_root
      hom x y root curve).2
  rw [multiplier]
  calc
    y * (h * h ^ field) = y ^ field * h ^ field := by rw [← mul_assoc, first]
    _ = (y * h) ^ field := (mul_pow y h field).symm
    _ = (y ^ field) ^ field := by rw [first]
    _ = y ^ (field * field) := by rw [pow_mul]

/-- Concrete scan arrays denote Frobenius squared on every finite
    published-curve seven-torsion point. -/
theorem scan_second_coordinates_on_seven_torsion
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
        Cryptopals.SchoofPsi7ScanData.secondX = x ^ (field * field) ∧
      y * Cryptopals.SchoofPsi7PowerCompute.denote hom x
        Cryptopals.SchoofPsi7ScanData.secondYRatio =
          y ^ (field * field) := by
  let hom := algebraMap (ZMod field) K
  obtain ⟨root, curve⟩ :=
    Cryptopals.SchoofPsi7PowerBridge.published_seven_torsion_root_and_curve
      x y point killed
  exact ⟨scan_second_x_at_classical_root hom x root,
    scan_second_y_at_classical_root hom x y root curve⟩

end Cryptopals.SchoofPsi7SquareBridge
