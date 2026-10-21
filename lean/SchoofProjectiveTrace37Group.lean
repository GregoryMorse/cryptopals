import SchoofProjectiveScanGroup

/-! A reusable finite Jacobian path for the Schoof equation
    π²(P) + [7]P = [3]π(P). Each intermediate is checked by the caller. -/
namespace Cryptopals.SchoofProjectiveTrace37Group

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofProjectiveScanGroup
open Cryptopals.QuadraticTwistCount

theorem checked_path_implies_group_trace
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (p p2 p3 p4 p7 image imageDouble image2 target candidate : Point K)
    (twoNonzero : (2 : K) ≠ 0)
    (pFinite : p.z ≠ 0) (p2Finite : p2.z ≠ 0)
    (p4Finite : p4.z ≠ 0)
    (imageFinite : image.z ≠ 0)
    (imageDoubleFinite : imageDouble.z ≠ 0)
    (pOnCurve : ∀ _h : p.z ≠ 0,
      (shortCurve a b).Nonsingular (p.x / p.z ^ 2) (p.y / p.z ^ 3))
    (imageOnCurve : ∀ _h : image.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image.x / image.z ^ 2) (image.y / image.z ^ 3))
    (image2OnCurve : ∀ _h : image2.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image2.x / image2.z ^ 2) (image2.y / image2.z ^ 3))
    (e2 : p2 = doubleHost a p)
    (e3 : p3 = addHost a p p2)
    (e4 : p4 = doubleHost a p2)
    (e7 : p7 = addHost a p3 p4)
    (eImageDouble : imageDouble = doubleHost a image)
    (eTarget : target = addHost a image2 p7)
    (eCandidate : candidate = addHost a image imageDouble)
    (scan : samePoint target candidate) :
    decode a b image2 image2OnCurve +
        7 • decode a b p pOnCurve =
      3 • decode a b image imageOnCurve := by
  have p2OnCurve : ∀ _h : p2.z ≠ 0,
      (shortCurve a b).Nonsingular
        (p2.x / p2.z ^ 2) (p2.y / p2.z ^ 3) := by
    intro h
    rw [e2] at h ⊢
    exact host_double_output_on_curve a b p pFinite twoNonzero
      pOnCurve h
  have p3OnCurve : ∀ _h : p3.z ≠ 0,
      (shortCurve a b).Nonsingular
        (p3.x / p3.z ^ 2) (p3.y / p3.z ^ 3) := by
    intro h
    rw [e3] at h ⊢
    exact host_add_onCurve a b p p2 twoNonzero
      pOnCurve p2OnCurve h
  have p4OnCurve : ∀ _h : p4.z ≠ 0,
      (shortCurve a b).Nonsingular
        (p4.x / p4.z ^ 2) (p4.y / p4.z ^ 3) := by
    intro h
    rw [e4] at h ⊢
    exact host_double_output_on_curve a b p2 p2Finite twoNonzero
      p2OnCurve h
  have p7OnCurve : ∀ _h : p7.z ≠ 0,
      (shortCurve a b).Nonsingular
        (p7.x / p7.z ^ 2) (p7.y / p7.z ^ 3) := by
    intro h
    rw [e7] at h ⊢
    exact host_add_onCurve a b p3 p4 twoNonzero
      p3OnCurve p4OnCurve h
  have imageDoubleOnCurve : ∀ _h : imageDouble.z ≠ 0,
      (shortCurve a b).Nonsingular
        (imageDouble.x / imageDouble.z ^ 2)
        (imageDouble.y / imageDouble.z ^ 3) := by
    intro h
    rw [eImageDouble] at h ⊢
    exact host_double_output_on_curve a b image imageFinite twoNonzero
      imageOnCurve h
  have targetOnCurve : ∀ _h : target.z ≠ 0,
      (shortCurve a b).Nonsingular
        (target.x / target.z ^ 2) (target.y / target.z ^ 3) := by
    intro h
    rw [eTarget] at h ⊢
    exact host_add_onCurve a b image2 p7 twoNonzero
      image2OnCurve p7OnCurve h
  have candidateOnCurve : ∀ _h : candidate.z ≠ 0,
      (shortCurve a b).Nonsingular
        (candidate.x / candidate.z ^ 2)
        (candidate.y / candidate.z ^ 3) := by
    intro h
    rw [eCandidate] at h ⊢
    exact host_add_onCurve a b image imageDouble twoNonzero
      imageOnCurve imageDoubleOnCurve h
  have d2 : decode a b p2 p2OnCurve =
      decode a b p pOnCurve + decode a b p pOnCurve := by
    simpa only [← e2] using
      decode_host_double a b p pFinite twoNonzero pOnCurve
        (by simpa only [← e2] using p2Finite)
  have d3 : decode a b p3 p3OnCurve =
      decode a b p pOnCurve + decode a b p2 p2OnCurve := by
    simpa only [← e3] using
      decode_host_add_eq_group a b p p2 twoNonzero
        pOnCurve p2OnCurve
  have d4 : decode a b p4 p4OnCurve =
      decode a b p2 p2OnCurve + decode a b p2 p2OnCurve := by
    simpa only [← e4] using
      decode_host_double a b p2 p2Finite twoNonzero p2OnCurve
        (by simpa only [← e4] using p4Finite)
  have d7 : decode a b p7 p7OnCurve =
      decode a b p3 p3OnCurve + decode a b p4 p4OnCurve := by
    simpa only [← e7] using
      decode_host_add_eq_group a b p3 p4 twoNonzero
        p3OnCurve p4OnCurve
  have dImageDouble : decode a b imageDouble imageDoubleOnCurve =
      decode a b image imageOnCurve +
        decode a b image imageOnCurve := by
    simpa only [← eImageDouble] using
      decode_host_double a b image imageFinite twoNonzero imageOnCurve
        (by simpa only [← eImageDouble] using imageDoubleFinite)
  have dTarget : decode a b target targetOnCurve =
      decode a b image2 image2OnCurve +
        decode a b p7 p7OnCurve := by
    simpa only [← eTarget] using
      decode_host_add_eq_group a b image2 p7 twoNonzero
        image2OnCurve p7OnCurve
  have dCandidate : decode a b candidate candidateOnCurve =
      decode a b image imageOnCurve +
        decode a b imageDouble imageDoubleOnCurve := by
    simpa only [← eCandidate] using
      decode_host_add_eq_group a b image imageDouble twoNonzero
        imageOnCurve imageDoubleOnCurve
  have dScan : decode a b target targetOnCurve =
      decode a b candidate candidateOnCurve :=
    (samePoint_iff_decode_eq a b target candidate
      targetOnCurve candidateOnCurve).mp scan
  rw [dTarget, d7, d3, d4, d2, dCandidate, dImageDouble] at dScan
  calc
    decode a b image2 image2OnCurve +
        7 • decode a b p pOnCurve =
      decode a b image2 image2OnCurve +
        ((decode a b p pOnCurve +
          (decode a b p pOnCurve + decode a b p pOnCurve)) +
          ((decode a b p pOnCurve + decode a b p pOnCurve) +
            (decode a b p pOnCurve + decode a b p pOnCurve))) := by
              simp only [succ_nsmul, zero_nsmul, zero_add]
              abel
    _ = decode a b image imageOnCurve +
        (decode a b image imageOnCurve +
          decode a b image imageOnCurve) := dScan
    _ = 3 • decode a b image imageOnCurve := by
      simp only [succ_nsmul, zero_nsmul, zero_add]
      abel

end Cryptopals.SchoofProjectiveTrace37Group
