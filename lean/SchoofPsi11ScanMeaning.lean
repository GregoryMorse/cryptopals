import SchoofPsi11ScanCrossFinal
import SchoofPsi11RootBridge
import SchoofPsi11ScanUnitMeaning

/-! Interpret the checked projective cross-products at every actual
    eleventh-division root on the curve. -/
namespace Cryptopals.SchoofPsi11ScanMeaning

open Cryptopals.SchoofPsi11ScanData

private abbrev field : ℕ := 233970423115425145524320034830162017933

noncomputable abbrev denotePair {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :=
  Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y

theorem scan_cross_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi11FastPair.cubic)).eval₂ hom x) :
    denotePair hom x y targetX * (denotePair hom x y candidateZ) ^ 2 =
        denotePair hom x y candidateX * (denotePair hom x y targetZ) ^ 2 ∧
      denotePair hom x y targetY * (denotePair hom x y candidateZ) ^ 3 =
        denotePair hom x y candidateY * (denotePair hom x y targetZ) ^ 3 := by
  obtain ⟨hx, hy⟩ :=
    Cryptopals.SchoofPsi11ScanCrossFinal.checked_projective_cross_products
  have xEqual := congrArg (denotePair hom x y) hx
  have yEqual := congrArg (denotePair hom x y) hy
  simp only [Cryptopals.SchoofPsi11FastPair.pairMul_at_root
    hom x y _ _ root curve] at xEqual yEqual
  constructor
  · simpa only [pow_two] using xEqual
  · simpa only [pow_three] using yEqual

theorem scan_same_point_at_root {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi11FastPair.cubic)).eval₂ hom x) :
    Cryptopals.SchoofProjective.samePoint
      ⟨denotePair hom x y targetX, denotePair hom x y targetY,
        denotePair hom x y targetZ⟩
      ⟨denotePair hom x y candidateX, denotePair hom x y candidateY,
        denotePair hom x y candidateZ⟩ := by
  have target_finite :=
    Cryptopals.SchoofPsi11ScanUnitMeaning.target_z_nonzero_at_root
      hom x y root
  have y_nonzero :=
    Cryptopals.SchoofPsi11ScanUnitMeaning.y_nonzero_at_root
      hom x y root curve
  have candidate_finite :=
    Cryptopals.SchoofPsi11ScanUnitMeaning.candidate_z_nonzero_at_root
      hom x y root y_nonzero
  unfold Cryptopals.SchoofProjective.samePoint
  simp only [target_finite, candidate_finite, or_self, ↓reduceIte]
  exact scan_cross_at_root hom x y root curve

end Cryptopals.SchoofPsi11ScanMeaning
