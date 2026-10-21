import SchoofPsi5SquareStages

/-! Cross-multiplied quotient identities for the published curve's
    five-torsion Frobenius-square action. -/
namespace Cryptopals.SchoofPsi5SquareIdentity

set_option maxRecDepth 8192
set_option maxHeartbeats 0

private abbrev field : Nat := 233970423115425145524320034830162017933

def denominator : List Int :=
  [45117304, 233970423115425145524320034830161637729, 0, 4]
def psiThree : List Int :=
  [233970423115425145524320034821127325332,
   135351912, 233970423115425145524320034830161447627, 0, 3]
def slopeNumerator : List Int :=
  [233970423115425145524320034830161922882, 0, 3]
def curveCubic : List Int :=
  [11279326, 233970423115425145524320034830161922882, 0, 1]
private def denominatorSquare : List Int :=
  [2035571120228416, 233970423115425145524320000522603117901,
   144555081616, 360938432,
   233970423115425145524320034830158976301, 0, 16]
private def doubleXNumerator : List Int :=
  [9034692601, 233970423115425145524320034830071783325,
   190102, 0, 1]
private def doubleYRatioNumerator : List Int :=
  [233970423115425145524319716772174624819,
   8576889725008, 233970423115425145524320034739815091923,
   451173040, 233970423115425145524320034830161067423, 0, 2]

/-- The source-array quotient calculation for the x-coordinate power. -/
theorem frobenius_square_x_cross :
    Cryptopals.SchoofPsi5SquareCompute.mulMod
      denominator Cryptopals.SchoofPsi5XStage7.value46 =
        doubleXNumerator := by
  decide +kernel

/-- The source-array quotient calculation for y^(p²-1)/y's factor. -/
theorem frobenius_square_y_cross :
    Cryptopals.SchoofPsi5SquareCompute.mulMod
      denominatorSquare Cryptopals.SchoofPsi5YRatioStage7.value44 =
        doubleYRatioNumerator := by
  decide +kernel

theorem double_x_numerator_source_formula :
    Cryptopals.SchoofIntBridge.sourceIntegerAdd field
      (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
        field [0, 1] denominator)
      (Cryptopals.SchoofIntBridge.sourceIntegerNeg field psiThree) =
        doubleXNumerator := by
  decide +kernel

theorem double_y_ratio_numerator_source_formula :
    Cryptopals.SchoofIntBridge.sourceIntegerAdd field
      (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field [2]
        (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
          field slopeNumerator psiThree))
      (Cryptopals.SchoofIntBridge.sourceIntegerNeg field
        denominatorSquare) = doubleYRatioNumerator := by
  decide +kernel

theorem denominator_square_source_formula :
    Cryptopals.SchoofIntBridge.multiplyIntegerLoops
      field denominator denominator = denominatorSquare := by
  decide +kernel

theorem denominator_source_formula :
    Cryptopals.SchoofIntBridge.multiplyIntegerLoops
      field [4] curveCubic = denominator := by
  decide +kernel

theorem psi_three_source_formula :
    Cryptopals.SchoofIntBridge.sourceIntegerAdd field
      (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field [12]
        (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
          field [0, 1] curveCubic))
      (Cryptopals.SchoofIntBridge.sourceIntegerNeg field
        (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
          field slopeNumerator slopeNumerator)) = psiThree := by
  decide +kernel

theorem x_cross_under_source_meaning
    {E : Type*} [Field E] (denote : List Int → E)
    (mulModMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi5SquareCompute.mulMod left right) =
        denote left * denote right)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
        field left right) = denote left * denote right)
    (addMeaning : ∀ left right,
      denote (Cryptopals.SchoofIntBridge.sourceIntegerAdd
        field left right) = denote left + denote right)
    (negMeaning : ∀ value,
      denote (Cryptopals.SchoofIntBridge.sourceIntegerNeg
        field value) = -denote value) :
    denote denominator * denote Cryptopals.SchoofPsi5XStage7.value46 =
      denote [0, 1] * denote denominator - denote psiThree := by
  calc
    denote denominator * denote Cryptopals.SchoofPsi5XStage7.value46 =
        denote (Cryptopals.SchoofPsi5SquareCompute.mulMod
          denominator Cryptopals.SchoofPsi5XStage7.value46) :=
      (mulModMeaning denominator Cryptopals.SchoofPsi5XStage7.value46).symm
    _ = denote doubleXNumerator := by rw [frobenius_square_x_cross]
    _ = denote (Cryptopals.SchoofIntBridge.sourceIntegerAdd field
        (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
          field [0, 1] denominator)
        (Cryptopals.SchoofIntBridge.sourceIntegerNeg field psiThree)) := by
      rw [double_x_numerator_source_formula]
    _ = denote [0, 1] * denote denominator - denote psiThree := by
      rw [addMeaning, mulMeaning, negMeaning]
      ring

theorem y_cross_under_source_meaning
    {E : Type*} [Field E] (denote : List Int → E)
    (mulModMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi5SquareCompute.mulMod left right) =
        denote left * denote right)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
        field left right) = denote left * denote right)
    (addMeaning : ∀ left right,
      denote (Cryptopals.SchoofIntBridge.sourceIntegerAdd
        field left right) = denote left + denote right)
    (negMeaning : ∀ value,
      denote (Cryptopals.SchoofIntBridge.sourceIntegerNeg
        field value) = -denote value) :
    denote denominatorSquare *
      denote Cryptopals.SchoofPsi5YRatioStage7.value44 =
        denote [2] * (denote slopeNumerator * denote psiThree) -
          denote denominatorSquare := by
  calc
    denote denominatorSquare *
        denote Cryptopals.SchoofPsi5YRatioStage7.value44 =
        denote (Cryptopals.SchoofPsi5SquareCompute.mulMod
          denominatorSquare Cryptopals.SchoofPsi5YRatioStage7.value44) :=
      (mulModMeaning denominatorSquare
        Cryptopals.SchoofPsi5YRatioStage7.value44).symm
    _ = denote doubleYRatioNumerator := by rw [frobenius_square_y_cross]
    _ = denote (Cryptopals.SchoofIntBridge.sourceIntegerAdd field
        (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field [2]
          (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
            field slopeNumerator psiThree))
        (Cryptopals.SchoofIntBridge.sourceIntegerNeg
          field denominatorSquare)) := by
      rw [double_y_ratio_numerator_source_formula]
    _ = denote [2] * (denote slopeNumerator * denote psiThree) -
        denote denominatorSquare := by
      rw [addMeaning, mulMeaning, mulMeaning, negMeaning]
      ring

theorem denominator_square_under_source_meaning
    {E : Type*} [Field E] (denote : List Int → E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
        field left right) = denote left * denote right) :
    denote denominatorSquare = denote denominator ^ 2 := by
  calc
    denote denominatorSquare =
        denote (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
          field denominator denominator) := by
      rw [denominator_square_source_formula]
    _ = denote denominator * denote denominator :=
      mulMeaning denominator denominator
    _ = denote denominator ^ 2 := by rw [pow_two]

/-- The complete source-shaped binary ladders and cross products, evaluated
    at every root of the normalized published five-division polynomial. -/
theorem published_frobenius_square_quotient
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (root : (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (Cryptopals.SchoofPsi5SquareCompute.initial ++ [5])
          Cryptopals.SchoofPsi5SquareCompute.inverseLead))).eval₂ hom x = 0) :
    let ev := Cryptopals.SchoofPsi5SquareCompute.denote hom x
    ev denominator * x ^ (field * field) =
      x * ev denominator - ev psiThree ∧
    ev denominator ^ 2 *
      (ev curveCubic) ^ ((field * field - 1) / 2) =
        2 * ev slopeNumerator * ev psiThree - ev denominator ^ 2 := by
  let ev := Cryptopals.SchoofPsi5SquareCompute.denote hom x
  have mm : ∀ left right,
      ev (Cryptopals.SchoofPsi5SquareCompute.mulMod left right) =
        ev left * ev right := by
    intro left right
    exact Cryptopals.SchoofPsi5SquareCompute.denote_mulMod_at_root
      hom x left right root
  have sm : ∀ left right,
      ev (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
        field left right) = ev left * ev right := by
    intro left right
    exact Cryptopals.SchoofPsi5SquareCompute.denote_source_mul
      hom x left right
  have sa : ∀ left right,
      ev (Cryptopals.SchoofIntBridge.sourceIntegerAdd
        field left right) = ev left + ev right := by
    intro left right
    exact Cryptopals.SchoofPsi5SquareCompute.denote_source_add
      hom x left right
  have sn : ∀ value,
      ev (Cryptopals.SchoofIntBridge.sourceIntegerNeg
        field value) = -ev value := by
    intro value
    exact Cryptopals.SchoofPsi5SquareCompute.denote_source_neg
      hom x value
  have xp := Cryptopals.SchoofPsi5SquareStages.x_ladder
    ev x mm (Cryptopals.SchoofPsi5SquareCompute.denote_x hom x)
  change ev Cryptopals.SchoofPsi5XStage7.value46 =
    x ^ (field * field) at xp
  have yp := Cryptopals.SchoofPsi5SquareStages.yratio_ladder
    ev (ev curveCubic) mm rfl
  change ev Cryptopals.SchoofPsi5YRatioStage7.value44 =
    (ev curveCubic) ^ ((field * field - 1) / 2) at yp
  have xc := x_cross_under_source_meaning ev mm sm sa sn
  have yc := y_cross_under_source_meaning ev mm sm sa sn
  have ds := denominator_square_under_source_meaning ev sm
  have hx : ev [0, 1] = x :=
    Cryptopals.SchoofPsi5SquareCompute.denote_x hom x
  have htwo : ev [2] = 2 :=
    Cryptopals.SchoofPsi5SquareCompute.denote_two hom x
  constructor
  · calc
      ev denominator * x ^ (field * field) =
          ev denominator * ev Cryptopals.SchoofPsi5XStage7.value46 := by rw [xp]
      _ = ev [0, 1] * ev denominator - ev psiThree := xc
      _ = x * ev denominator - ev psiThree := by
        rw [hx]
  · calc
      ev denominator ^ 2 *
          (ev curveCubic) ^ ((field * field - 1) / 2) =
          ev denominatorSquare *
            ev Cryptopals.SchoofPsi5YRatioStage7.value44 := by
        rw [ds, yp]
      _ = ev [2] * (ev slopeNumerator * ev psiThree) -
          ev denominatorSquare := yc
      _ = 2 * ev slopeNumerator * ev psiThree -
          ev denominator ^ 2 := by
        rw [htwo, ds]
        ring

end Cryptopals.SchoofPsi5SquareIdentity
