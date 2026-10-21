import SchoofPsi17UnitMeaning
import SchoofPsi17JacobianSource

/-! Checked quotient inverses make every scalar-path output finite. -/
namespace Cryptopals.SchoofPsi17Finite

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem two_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17ScalarData.two).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17TwoZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17TwoZUnit.checked

theorem four_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17ScalarData.four).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17FourZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17FourZUnit.checked

theorem eight_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17ScalarData.eight).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17EightZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17EightZUnit.checked

theorem ten_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17ScalarData.ten).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17TenZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17TenZUnit.checked

theorem firstTwo_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17ScalarData.firstTwo).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17FirstTwoZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17FirstTwoZUnit.checked

theorem firstFour_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17ScalarData.firstFour).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17FirstFourZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17FirstFourZUnit.checked

theorem firstEight_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17ScalarData.firstEight).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17FirstEightZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17FirstEightZUnit.checked

theorem firstFive_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17ScalarData.firstFive).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17FirstFiveZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17FirstFiveZUnit.checked

theorem firstThirteen_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17ScalarData.firstThirteen).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17FirstThirteenZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17FirstThirteenZUnit.checked

theorem total_finite
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi17JacobianSource.total).z ≠ 0 := by
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi17TotalZUnit.value ≠ 0
  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
    hom x y _ _ root curve Cryptopals.SchoofPsi17TotalZUnit.checked

end Cryptopals.SchoofPsi17Finite
