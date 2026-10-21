import SEAElkiesSignedScanHostFrobenius
import SEAElkiesIncrementalBaseChange

set_option autoImplicit false

/-! The host's `current` point and sign-flipped comparison operand. -/
namespace Cryptopals.SEAElkiesCandidateOperand

open Polynomial SchoofPairProjective
open SEAElkiesProjectiveBaseChange SEAElkiesIncrementalBaseChange
open SEAElkiesSignedScan SEAElkiesCyclicKernel
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SchoofSplitTermination

noncomputable def negRaw {F : Type*} [Field F]
    (point : RawPoint (K := F)) : RawPoint (K := F) :=
  ⟨point.x, qneg point.y, point.z⟩

theorem fieldSpecializeHom_negRaw
    {F E : Type*} [Field F] [Field E]
    (hom : F →+* E) (x y : E)
    (point : RawPoint (K := F)) :
    fieldSpecializeHom hom x y (negRaw point) =
      ⟨(fieldSpecializeHom hom x y point).x,
        -(fieldSpecializeHom hom x y point).y,
        (fieldSpecializeHom hom x y point).z⟩ := by
  apply SchoofProjective.Point.ext <;>
    simp [fieldSpecializeHom, negRaw, evaluate_qneg]

def negCertified {K : Type*} [Field K]
    (a b : K) (point : SchoofProjectiveScale.Certified a b) :
    SchoofProjectiveScale.Certified a b :=
  ⟨⟨point.raw.x, -point.raw.y, point.raw.z⟩, by
    intro finite
    have base := point.onCurve finite
    have negated := ((QuadraticTwistCount.shortCurve a b).nonsingular_neg
      (point.raw.x / point.raw.z ^ 2)
      (point.raw.y / point.raw.z ^ 3)).2 base
    simpa [QuadraticTwistCount.shortCurve,
      WeierstrassCurve.Affine.negY, neg_div] using negated⟩

theorem decoded_negCertified
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) (point : SchoofProjectiveScale.Certified a b) :
    SchoofProjectiveScale.decoded (negCertified a b point) =
      -SchoofProjectiveScale.decoded point := by
  apply SchoofProjectiveGroup.groupAffine_injective a b
  by_cases finite : point.raw.z = 0
  · simp [SchoofProjectiveScale.decoded,
      SchoofProjectiveGroup.decode, negCertified, finite,
      SchoofProjectiveGroup.groupAffine]
  · have decodedP : SchoofProjectiveScale.decoded point =
        WeierstrassCurve.Affine.Point.some
          (point.raw.x / point.raw.z ^ 2)
          (point.raw.y / point.raw.z ^ 3)
          (point.onCurve finite) := by
      simp [SchoofProjectiveScale.decoded,
        SchoofProjectiveGroup.decode, finite]
    rw [decodedP, WeierstrassCurve.Affine.Point.neg_some]
    simp [SchoofProjectiveScale.decoded,
      SchoofProjectiveGroup.decode, negCertified, finite,
      SchoofProjectiveGroup.groupAffine,
      QuadraticTwistCount.shortCurve,
      WeierstrassCurve.Affine.negY, neg_div]

noncomputable def signedRaw
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a : F) (base : RawPoint (K := F))
    {d : Nat} (candidate : Fin d × Bool) : RawPoint (K := F) :=
  let current := qincrement psi f a base candidate.1.val
  if candidate.2 then current else negRaw current

noncomputable def signedCertified
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K)
    [(QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (base : SchoofProjectiveScale.Certified a b)
    {d : Nat} (candidate : Fin d × Bool) :
    SchoofProjectiveScale.Certified a b :=
  let current := certifiedIncrement a b twoNonzero base candidate.1.val
  if candidate.2 then current else negCertified a b current

theorem fieldSpecializeHom_signedRaw_visited
    {F K : Type*} [Field F] [Field K]
    [DecidableEq F] [DecidableEq K]
    (hom : F →+* K) (psi f : F[X]) (a b : F) (x y : K)
    [(QuadraticTwistCount.shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (base : RawPoint (K := F))
    (certifiedBase : SchoofProjectiveScale.Certified (hom a) (hom b))
    (baseMeaning : fieldSpecializeHom hom x y base = certifiedBase.raw)
    {d : Nat} (candidate : Fin d × Bool)
    (visited : VisitedIncremental psi f a base candidate.1.val) :
    fieldSpecializeHom hom x y (signedRaw psi f a base candidate) =
      (signedCertified (hom a) (hom b) twoNonzero
        certifiedBase candidate).raw := by
  have current := fieldSpecializeHom_qincrement_visited hom psi f a b x y
    twoNonzero root curveEquation base certifiedBase baseMeaning
    candidate.1.val visited
  by_cases sign : candidate.2
  · simpa [signedRaw, signedCertified, sign] using current
  · simp [signedRaw, signedCertified, sign,
      fieldSpecializeHom_negRaw, current, negCertified]

theorem decoded_signedCertified
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K)
    [(QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (base : SchoofProjectiveScale.Certified a b)
    {d : Nat} (candidate : Fin d × Bool) :
    SchoofProjectiveScale.decoded
      (signedCertified a b twoNonzero base candidate) =
        signedHalf (SchoofProjectiveScale.decoded base) d candidate := by
  by_cases sign : candidate.2
  · simp [signedCertified, signedHalf, sign,
      decoded_certifiedIncrement, halfPoint]
  · simp [signedCertified, signedHalf, sign,
      decoded_negCertified, decoded_certifiedIncrement, halfPoint]

theorem component_signed_operands
    {F K : Type*} [Field F] [Field K]
    [DecidableEq F] [DecidableEq K]
    (hom : F →+* K) (f : F[X]) (a b : F)
    [(QuadraticTwistCount.shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (component : RuntimeComponent F) (x y : K)
    (compatible : component.compatibleOver hom f x y)
    (onCurve : (QuadraticTwistCount.shortCurve
      (hom a) (hom b)).Nonsingular x y)
    (d : Nat)
    (adds : ∀ steps : Nat, steps + 1 < d →
      VisitedAdd component.modulus f
        (qincrement component.modulus f a
          (componentBase component) steps)
        (componentBase component)) :
    (∀ candidate : Fin d × Bool,
      fieldSpecializeHom hom x y
        (signedRaw component.modulus f a
          (componentBase component) candidate) =
        (signedCertified (hom a) (hom b) twoNonzero
          (SchoofProjectiveScale.affineCertified
            (hom a) (hom b) x y onCurve) candidate).raw) ∧
    (∀ candidate : Fin d × Bool,
      SchoofProjectiveScale.decoded
        (signedCertified (hom a) (hom b) twoNonzero
          (SchoofProjectiveScale.affineCertified
            (hom a) (hom b) x y onCurve) candidate) =
        signedHalf (SchoofProjectiveScale.decoded
          (SchoofProjectiveScale.affineCertified
            (hom a) (hom b) x y onCurve)) d candidate) := by
  constructor
  · intro candidate
    apply fieldSpecializeHom_signedRaw_visited hom component.modulus
      f a b x y twoNonzero compatible.1
      (by simpa [pow_two] using compatible.2.1)
      (componentBase component)
      (SchoofProjectiveScale.affineCertified
        (hom a) (hom b) x y onCurve)
      (componentBase_meaning hom f component x y compatible)
      candidate
    exact visited_incremental_of_adds component.modulus f a
      (componentBase component) d adds candidate.1.val candidate.1.isLt
  · intro candidate
    exact decoded_signedCertified (hom a) (hom b) twoNonzero
      (SchoofProjectiveScale.affineCertified
        (hom a) (hom b) x y onCurve) candidate

end Cryptopals.SEAElkiesCandidateOperand
