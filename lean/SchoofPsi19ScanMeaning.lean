import SchoofPsi19ScanCross0
import SchoofPsi19ScanCross1
import SchoofPsi19ScanCross2
import SchoofPsi19ScanCross3
import SchoofPsi19ScanCross4
import SchoofPsi19ScanCross5
import SchoofPsi19ScanCross6
import SchoofPsi19ScanCross7
import SchoofPsi19ScanCross8
import SchoofPsi19ScanCross9
import SchoofPsi19UnitMeaning

/-! The checked cross-products identify the two finite projective
    sides of the Psi-19 trace equation at every classical root. -/
namespace Cryptopals.SchoofPsi19ScanMeaning

open Cryptopals.SchoofPsi19ScanData

private abbrev field : ℕ := 233970423115425145524320034830162017933

noncomputable abbrev denotePair {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :=
  Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y

theorem scan_cross_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePair hom x y totalX * (denotePair hom x y rhsZ) ^ 2 =
        denotePair hom x y rhsX * (denotePair hom x y totalZ) ^ 2 ∧
      denotePair hom x y totalY * (denotePair hom x y rhsZ) ^ 3 =
        denotePair hom x y rhsY * (denotePair hom x y totalZ) ^ 3 := by
  let denote := denotePair hom x y
  have tz2 := congrArg denote Cryptopals.SchoofPsi19ScanCross0.total_z_squared
  have rz2 := congrArg denote Cryptopals.SchoofPsi19ScanCross1.rhs_z_squared
  have tz3 := congrArg denote Cryptopals.SchoofPsi19ScanCross2.total_z_cubed
  have rz3 := congrArg denote Cryptopals.SchoofPsi19ScanCross3.rhs_z_cubed
  have xl := congrArg denote Cryptopals.SchoofPsi19ScanCross4.x_left
  have xr := congrArg denote Cryptopals.SchoofPsi19ScanCross5.x_right
  have yl := congrArg denote Cryptopals.SchoofPsi19ScanCross6.y_left
  have yr := congrArg denote Cryptopals.SchoofPsi19ScanCross7.y_right
  have xe := congrArg denote Cryptopals.SchoofPsi19ScanCross8.x_agrees
  have ye := congrArg denote Cryptopals.SchoofPsi19ScanCross9.y_agrees
  dsimp [denote, denotePair] at tz2 rz2 tz3 rz3 xl xr yl yr
  simp only [Cryptopals.SchoofPsi19FastPair.pairMul_at_root
    hom x y _ _ root curve] at tz2 rz2 tz3 rz3 xl xr yl yr
  have tz2m : denote totalZSquared = denote totalZ ^ 2 := by
    simpa only [pow_two] using tz2.symm
  have rz2m : denote rhsZSquared = denote rhsZ ^ 2 := by
    simpa only [pow_two] using rz2.symm
  have tz3m : denote totalZCubed = denote totalZ ^ 3 := by
    calc
      denote totalZCubed = denote totalZSquared * denote totalZ := tz3.symm
      _ = denote totalZ ^ 3 := by rw [tz2m]; ring
  have rz3m : denote rhsZCubed = denote rhsZ ^ 3 := by
    calc
      denote rhsZCubed = denote rhsZSquared * denote rhsZ := rz3.symm
      _ = denote rhsZ ^ 3 := by rw [rz2m]; ring
  constructor
  · calc
      denote totalX * denote rhsZ ^ 2 =
          denote totalX * denote rhsZSquared := by rw [rz2m]
      _ = denote xLeft := xl
      _ = denote xRight := xe
      _ = denote rhsX * denote totalZSquared := xr.symm
      _ = denote rhsX * denote totalZ ^ 2 := by rw [tz2m]
  · calc
      denote totalY * denote rhsZ ^ 3 =
          denote totalY * denote rhsZCubed := by rw [rz3m]
      _ = denote yLeft := yl
      _ = denote yRight := ye
      _ = denote rhsY * denote totalZCubed := yr.symm
      _ = denote rhsY * denote totalZ ^ 3 := by rw [tz3m]

theorem scan_same_point_at_root {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    Cryptopals.SchoofProjective.samePoint
      ⟨denotePair hom x y totalX, denotePair hom x y totalY,
        denotePair hom x y totalZ⟩
      ⟨denotePair hom x y rhsX, denotePair hom x y rhsY,
        denotePair hom x y rhsZ⟩ := by
  have totalFinite : denotePair hom x y totalZ ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19TotalZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19TotalZUnit.checked
  have rhsFinite : denotePair hom x y rhsZ ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19RhsZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve
        Cryptopals.SchoofPsi19RhsZUnit.checked
  unfold Cryptopals.SchoofProjective.samePoint
  simp only [totalFinite, rhsFinite, or_self, ↓reduceIte]
  exact scan_cross_at_root hom x y root curve

end Cryptopals.SchoofPsi19ScanMeaning
