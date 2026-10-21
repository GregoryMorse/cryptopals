import SchoofPsi17ScanCross0
import SchoofPsi17ScanCross1
import SchoofPsi17ScanCross2
import SchoofPsi17ScanCross3
import SchoofPsi17ScanCross4
import SchoofPsi17ScanCross5
import SchoofPsi17ScanCross6
import SchoofPsi17ScanCross7
import SchoofPsi17ScanCross8
import SchoofPsi17ScanCross9
import SchoofPsi17UnitMeaning

/-! The checked cross-products identify the two finite projective
    sides of the Psi-17 trace equation at every classical root. -/
namespace Cryptopals.SchoofPsi17ScanMeaning

open Cryptopals.SchoofPsi17ScanData

private abbrev field : ℕ := 233970423115425145524320034830162017933

noncomputable abbrev denotePair {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :=
  Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y

theorem scan_cross_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePair hom x y totalX * (denotePair hom x y thirteenZ) ^ 2 =
        denotePair hom x y thirteenX * (denotePair hom x y totalZ) ^ 2 ∧
      denotePair hom x y totalY * (denotePair hom x y thirteenZ) ^ 3 =
        denotePair hom x y thirteenY * (denotePair hom x y totalZ) ^ 3 := by
  let denote := denotePair hom x y
  have tz2 := congrArg denote Cryptopals.SchoofPsi17ScanCross0.total_z_squared
  have rz2 := congrArg denote Cryptopals.SchoofPsi17ScanCross1.thirteen_z_squared
  have tz3 := congrArg denote Cryptopals.SchoofPsi17ScanCross2.total_z_cubed
  have rz3 := congrArg denote Cryptopals.SchoofPsi17ScanCross3.thirteen_z_cubed
  have xl := congrArg denote Cryptopals.SchoofPsi17ScanCross4.x_left
  have xr := congrArg denote Cryptopals.SchoofPsi17ScanCross5.x_right
  have yl := congrArg denote Cryptopals.SchoofPsi17ScanCross6.y_left
  have yr := congrArg denote Cryptopals.SchoofPsi17ScanCross7.y_right
  have xe := congrArg denote Cryptopals.SchoofPsi17ScanCross8.x_agrees
  have ye := congrArg denote Cryptopals.SchoofPsi17ScanCross9.y_agrees
  dsimp [denote, denotePair] at tz2 rz2 tz3 rz3 xl xr yl yr
  simp only [Cryptopals.SchoofPsi17FastPair.pairMul_at_root
    hom x y _ _ root curve] at tz2 rz2 tz3 rz3 xl xr yl yr
  have tz2m : denote totalZSquared = denote totalZ ^ 2 := by
    simpa only [pow_two] using tz2.symm
  have rz2m : denote thirteenZSquared = denote thirteenZ ^ 2 := by
    simpa only [pow_two] using rz2.symm
  have tz3m : denote totalZCubed = denote totalZ ^ 3 := by
    calc
      denote totalZCubed = denote totalZSquared * denote totalZ := tz3.symm
      _ = denote totalZ ^ 3 := by rw [tz2m]; ring
  have rz3m : denote thirteenZCubed = denote thirteenZ ^ 3 := by
    calc
      denote thirteenZCubed = denote thirteenZSquared * denote thirteenZ := rz3.symm
      _ = denote thirteenZ ^ 3 := by rw [rz2m]; ring
  constructor
  · calc
      denote totalX * denote thirteenZ ^ 2 =
          denote totalX * denote thirteenZSquared := by rw [rz2m]
      _ = denote xLeft := xl
      _ = denote xRight := xe
      _ = denote thirteenX * denote totalZSquared := xr.symm
      _ = denote thirteenX * denote totalZ ^ 2 := by rw [tz2m]
  · calc
      denote totalY * denote thirteenZ ^ 3 =
          denote totalY * denote thirteenZCubed := by rw [rz3m]
      _ = denote yLeft := yl
      _ = denote yRight := ye
      _ = denote thirteenY * denote totalZCubed := yr.symm
      _ = denote thirteenY * denote totalZ ^ 3 := by rw [tz3m]

theorem scan_same_point_at_root {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    Cryptopals.SchoofProjective.samePoint
      ⟨denotePair hom x y totalX, denotePair hom x y totalY,
        denotePair hom x y totalZ⟩
      ⟨denotePair hom x y thirteenX, denotePair hom x y thirteenY,
        denotePair hom x y thirteenZ⟩ := by
  have totalFinite : denotePair hom x y totalZ ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi17TotalZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi17TotalZUnit.checked
  have thirteenFinite : denotePair hom x y thirteenZ ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi17FirstThirteenZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve
        Cryptopals.SchoofPsi17FirstThirteenZUnit.checked
  unfold Cryptopals.SchoofProjective.samePoint
  simp only [totalFinite, thirteenFinite, or_self, ↓reduceIte]
  exact scan_cross_at_root hom x y root curve

end Cryptopals.SchoofPsi17ScanMeaning
