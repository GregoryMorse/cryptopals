import SchoofPsi13ScanCross0
import SchoofPsi13ScanCross1
import SchoofPsi13ScanCross2
import SchoofPsi13ScanCross3
import SchoofPsi13ScanCross4
import SchoofPsi13ScanCross5
import SchoofPsi13ScanUnitMeaning
import SchoofPsi13JacobianMeaning

/-! The checked Ψ₁₃ cross-products identify π²(P)+π(P) with P at
    every classical division root on the curve. -/
namespace Cryptopals.SchoofPsi13ScanMeaning

open Cryptopals.SchoofPsi13ScanData

private abbrev field : ℕ := 233970423115425145524320034830162017933

noncomputable abbrev denotePair {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :=
  Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y

theorem scan_cross_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x) :
    denotePair hom x y totalX * (denotePair hom x y originZ) ^ 2 =
        denotePair hom x y originX * (denotePair hom x y totalZ) ^ 2 ∧
      denotePair hom x y totalY * (denotePair hom x y originZ) ^ 3 =
        denotePair hom x y originY * (denotePair hom x y totalZ) ^ 3 := by
  let denote := denotePair hom x y
  have z2 := congrArg denote Cryptopals.SchoofPsi13ScanCross0.z_squared
  have z3 := congrArg denote Cryptopals.SchoofPsi13ScanCross1.z_cubed
  have xp := congrArg denote Cryptopals.SchoofPsi13ScanCross2.x_right
  have yp := congrArg denote Cryptopals.SchoofPsi13ScanCross3.y_right
  have xe := congrArg denote Cryptopals.SchoofPsi13ScanCross4.x_agrees
  have ye := congrArg denote Cryptopals.SchoofPsi13ScanCross5.y_agrees
  dsimp [denote, denotePair] at z2 z3 xp yp
  simp only [Cryptopals.SchoofPsi13FastPair.pairMul_at_root
    hom x y _ _ root curve] at z2 z3 xp yp
  change denote totalZ * denote totalZ = denote zSquared at z2
  change denote totalZ * denote zSquared = denote zCubed at z3
  change denote originX * denote zSquared = denote xRight at xp
  change denote originY * denote zCubed = denote yRight at yp
  have z2Meaning : denote zSquared = denote totalZ ^ 2 := by
    simpa only [pow_two] using z2.symm
  have z3Meaning : denote zCubed = denote totalZ ^ 3 := by
    rw [← z3, z2Meaning]
    ring
  have originZMeaning : denote originZ = 1 := by
    simp [denote, denotePair, originZ,
      Cryptopals.SchoofIntegerCertificate.integerPairAt,
      Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  constructor
  · change denote totalX * denote originZ ^ 2 =
      denote originX * denote totalZ ^ 2
    rw [originZMeaning, one_pow, mul_one]
    calc
      denote totalX = denote xRight := xe
      _ = denote originX * denote zSquared := xp.symm
      _ = denote originX * denote totalZ ^ 2 := by rw [z2Meaning]
  · change denote totalY * denote originZ ^ 3 =
      denote originY * denote totalZ ^ 3
    rw [originZMeaning, one_pow, mul_one]
    calc
      denote totalY = denote yRight := ye
      _ = denote originY * denote zCubed := yp.symm
      _ = denote originY * denote totalZ ^ 3 := by rw [z3Meaning]

theorem scan_same_point_at_root {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x) :
    Cryptopals.SchoofProjective.samePoint
      ⟨denotePair hom x y totalX, denotePair hom x y totalY,
        denotePair hom x y totalZ⟩
      ⟨denotePair hom x y originX, denotePair hom x y originY,
        denotePair hom x y originZ⟩ := by
  have totalFinite :=
    Cryptopals.SchoofPsi13ScanUnitMeaning.total_z_nonzero_at_root
      hom x y root
  have originFinite : denotePair hom x y originZ ≠ 0 := by
    simp [denotePair, originZ,
      Cryptopals.SchoofIntegerCertificate.integerPairAt,
      Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  unfold Cryptopals.SchoofProjective.samePoint
  simp only [totalFinite, originFinite, or_self, ↓reduceIte]
  exact scan_cross_at_root hom x y root curve

end Cryptopals.SchoofPsi13ScanMeaning
