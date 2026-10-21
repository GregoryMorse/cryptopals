import SchoofPsi7PowerBridge

/-! Correctness of the source-shaped second Frobenius exponentiation. The
    first remainders are kernel-checked concrete arrays; the same proven
    pair-power loop computes their `p`-th powers without a second,
    near-duplicate 354-product certificate ladder. -/
namespace Cryptopals.SchoofPsi7SecondPower

open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

private def cubic : List ℤ := [11279326, -95051, 0, 1]

def secondPower (value : List ℤ) : Pair (List ℤ) :=
  pythonIntegerPairPower field
    Cryptopals.SchoofPsi7PowerCompute.initial 7
    Cryptopals.SchoofPsi7PowerCompute.inverseLead cubic
    ⟨value, []⟩ field

theorem pure_pair_at
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (value : List ℤ) :
    integerPairAt field hom x y ⟨value, []⟩ =
      Cryptopals.SchoofPsi7PowerCompute.denote hom x value := by
  simp [integerPairAt, Cryptopals.SchoofPsi7PowerCompute.denote,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty,
    Cryptopals.SchoofIntBridge.castCoefficients]

theorem source_power_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
    (value : List ℤ) :
    integerPairAt field hom x y (secondPower value) =
      (Cryptopals.SchoofPsi7PowerCompute.denote hom x value) ^ field := by
  have normalized :=
    Cryptopals.SchoofPsi7PowerBridge.normalized_source_root_of_classical
      hom x root
  have curveAt : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field cubic)).eval₂
          hom x := by
    rw [← pow_two, curve]
    exact (Cryptopals.SchoofPsi7PowerBridge.cubic_denotation hom x).symm
  have power := pythonIntegerPairPower_at_root field hom
    Cryptopals.SchoofPsi7PowerCompute.initial cubic 7
    Cryptopals.SchoofPsi7PowerCompute.inverseLead x y
    (⟨value, []⟩ : Pair (List ℤ)) field
    Cryptopals.SchoofPsi7PowerCompute.inverse_lead_mod_field
    normalized curveAt
  simpa only [secondPower, pure_pair_at] using power

/-- The source pair-power loop applied to the checked `x^p` array
    evaluates to `x^(p²)` at every classical seventh-division root. -/
theorem x_frobenius_square_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    integerPairAt field hom x y
      (secondPower Cryptopals.SchoofPsi7XStage22.value2) =
        x ^ (field * field) := by
  rw [source_power_at_classical_root hom x y root curve,
    Cryptopals.SchoofPsi7PowerBridge.x_frobenius_at_classical_root hom x root,
    pow_mul]

/-- The same source loop computes the Frobenius conjugate of the
    y-coordinate multiplier from the first checked ladder. -/
theorem yratio_frobenius_square_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    integerPairAt field hom x y
      (secondPower Cryptopals.SchoofPsi7YRatioStage21.value8) =
        (x ^ 3 + hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field)) ^
            (((field - 1) / 2) * field) := by
  rw [source_power_at_classical_root hom x y root curve,
    Cryptopals.SchoofPsi7PowerBridge.yratio_frobenius_at_classical_root
      hom x root, pow_mul]

/-- Multiplying the checked first y multiplier by its source-computed
    Frobenius conjugate gives the genuine second Frobenius y-coordinate. -/
theorem y_frobenius_square_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    y * Cryptopals.SchoofPsi7PowerCompute.denote hom x
          Cryptopals.SchoofPsi7YRatioStage21.value8 *
        integerPairAt field hom x y
          (secondPower Cryptopals.SchoofPsi7YRatioStage21.value8) =
      y ^ (field * field) := by
  let h := Cryptopals.SchoofPsi7PowerCompute.denote hom x
    Cryptopals.SchoofPsi7YRatioStage21.value8
  have first : y * h = y ^ field :=
    (Cryptopals.SchoofPsi7PowerBridge.frobenius_coordinates_at_classical_root
      hom x y root curve).2
  have conjugate : integerPairAt field hom x y
      (secondPower Cryptopals.SchoofPsi7YRatioStage21.value8) = h ^ field := by
    rw [yratio_frobenius_square_at_classical_root hom x y root curve,
      ← curve]
    have hMeaning : h = (y ^ 2) ^ ((field - 1) / 2) := by
      dsimp [h]
      rw [Cryptopals.SchoofPsi7PowerBridge.yratio_frobenius_at_classical_root
        hom x root, ← curve]
      norm_num [field]
    rw [hMeaning]
    rw [pow_mul]
  change y * h * _ = _
  rw [conjugate]
  calc
    y * h * h ^ field = y ^ field * h ^ field := by rw [first]
    _ = (y * h) ^ field := (mul_pow y h field).symm
    _ = (y ^ field) ^ field := by rw [first]
    _ = y ^ (field * field) := by rw [pow_mul]

/-- Both source-shaped second-power expressions denote the coordinates
    of geometric Frobenius squared on every finite seven-torsion point. -/
theorem frobenius_square_coordinates_on_seven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (killed : 7 • WeierstrassCurve.Affine.Point.some x y point = 0) :
    let hom := algebraMap (ZMod field) K
    integerPairAt field hom x y
        (secondPower Cryptopals.SchoofPsi7XStage22.value2) =
          x ^ (field * field) ∧
      y * Cryptopals.SchoofPsi7PowerCompute.denote hom x
          Cryptopals.SchoofPsi7YRatioStage21.value8 *
        integerPairAt field hom x y
          (secondPower Cryptopals.SchoofPsi7YRatioStage21.value8) =
            y ^ (field * field) := by
  let hom := algebraMap (ZMod field) K
  obtain ⟨root, curve⟩ :=
    Cryptopals.SchoofPsi7PowerBridge.published_seven_torsion_root_and_curve
      x y point killed
  exact ⟨x_frobenius_square_at_classical_root hom x y root curve,
    y_frobenius_square_at_classical_root hom x y root curve⟩

end Cryptopals.SchoofPsi7SecondPower
