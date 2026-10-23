import SEAActualEtaSourceAtkin59
import SEAAtkinTraceSign59
import SEACanonicalCurveTransport59

set_option autoImplicit false
set_option maxHeartbeats 2400000
set_option linter.style.haveILetI false

/-! Return from the canonical j model to the original curve without
assuming its rational coordinate scale is a square. Square scaling preserves
the trace; nonsquare scaling negates it, and Atkin retains both signs. -/
namespace Cryptopals.SEAOriginalAtkinTrace59

open Polynomial WeierstrassCurve QuadraticTwistCount SEAEtaCanonicalModel59
open SEACanonicalCurveTransport59 SEAEtaLocalizedNorm59 SEACompiledSourceCurve59
open SEACompiledKernelProduct59 SEAActualEtaSourceAtkin59 SEAActualFiberLabels59
open SEACyclicKernelFrobenius59 SEAComputedSubgroupFrobenius59

private theorem short_trace_agrees {F : Type} [Field F] [Finite F] (a b : F) :
    (shortCurve a b).frobeniusTrace=(SchoofTorsionRing.shortCurve a b).frobeniusTrace := by
  rfl

theorem canonical_trace_eq_or_neg {F : Type} [Field F] [Fintype F] [DecidableEq F]
    [NeZero (2:F)] [NeZero (3:F)] (a b : F)
    [(shortCurve a b).IsElliptic]
    [(shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))).IsElliptic]
    (aNonzero : a≠0) (bNonzero : b≠0) (odd : ringChar F≠2) :
    (shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))).frobeniusTrace =
        (shortCurve a b).frobeniusTrace ∨
      (shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))).frobeniusTrace =
        -(shortCurve a b).frobeniusTrace := by
  classical
  have smooth := short_curve_cubic_discriminant_nonzero a b
  let q := coordinateScale a b
  have qNZ : q≠0 := coordinate_scale_nonzero a b aNonzero bNonzero
  by_cases square : IsSquare q
  · left
    obtain ⟨u,root⟩ := square
    have uNZ : u≠0 := by intro zero; apply qNZ; rw [root,zero,zero_mul]
    let unit := Units.mk0 u uNZ
    have rootSquare : (unit:F)^2=coordinateScale a b := by
      simpa only [unit,Units.val_mk0,pow_two] using root.symm
    have cards := Nat.card_congr (canonicalPointScale a b smooth bNonzero unit rootSquare).toEquiv
    rw [WeierstrassCurve.frobeniusTrace_eq_card_point,WeierstrassCurve.frobeniusTrace_eq_card_point,cards]
  · right
    have target : shortCurve (a*q^2) (b*q^3) =
        shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b)) := by
      rw [canonical_a_is_scaled a b smooth bNonzero,canonical_b_is_scaled a b smooth bNonzero]
      congr 1 <;> ring
    haveI : (shortCurve (a*q^2) (b*q^3)).IsElliptic := by rw [target]; infer_instance
    have paired := paired_short_curve_card q a b odd
      (quadraticChar_neg_one_iff_not_isSquare.mpr square) qNZ
    rw [target] at paired
    have integerPair := congrArg (fun n : Nat => (n : Int)) paired
    simp only [Nat.cast_add,Nat.cast_mul,Nat.cast_ofNat] at integerPair
    rw [WeierstrassCurve.frobeniusTrace_eq_card_point,WeierstrassCurve.frobeniusTrace_eq_card_point,
      Nat.card_eq_fintype_card]
    change (Fintype.card F : Int)+1-(Nat.card (shortCurve (canonicalA (jInvariant a b))
      (canonicalB (jInvariant a b))).Point : Int) =
      -((Fintype.card F : Int)+1-(Nat.card (shortCurve a b).Point : Int))
    omega

variable (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

theorem original_fast_order_retains_actual_trace (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (admissible : ell+1<p) (a b : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (nonzero : (Polynomial.eval₂RingHom (primeSpecialization p ell admissible) (jInvariant a b))
      (denominatorNorm ell terms) ≠ 0)
    (cells : List Int)
    (denotation : SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p cells)=
      SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b))
    (order : Nat) (accepted : SEAAtkinDegreeController.fastDegreeModel p ell cells=some order) :
    ((SchoofTorsionRing.shortCurve a b).frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell (Nat.card (ZMod p) : ZMod ell) order := by
  let f := primeSpecialization p ell admissible
  let fOmega := (algebraMap (ZMod p) (Ω p)).comp f
  haveI : NeZero (2:ZMod p) := ⟨mapped_small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  haveI : NeZero (3:ZMod p) := ⟨mapped_small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  have lifted := (denominator_norm_embedding_nonzero_iff ell terms f (algebraMap (ZMod p) (Ω p))
    (jInvariant a b)).mpr nonzero
  haveI := base_curve_is_elliptic p ell terms large fOmega (jInvariant a b) lifted
  haveI : (shortCurve a b).IsElliptic := by
    change (SchoofTorsionRing.shortCurve a b).IsElliptic
    infer_instance
  haveI : (shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))).IsElliptic := by
    change (canonicalCurve p (jInvariant a b)).IsElliptic
    infer_instance
  have canonical := prime_fast_order_retains_actual_trace p ell terms large admissible (jInvariant a b)
    nonzero cells denotation order accepted
  obtain same | opposite := canonical_trace_eq_or_neg a b aNonzero bNonzero
    (by rw [ZMod.ringChar_zmod_n]; omega)
  · rw [short_trace_agrees,short_trace_agrees] at same
    change ((SchoofTorsionRing.shortCurve (canonicalA (jInvariant a b))
      (canonicalB (jInvariant a b))).frobeniusTrace : ZMod ell) ∈ _ at canonical
    rw [same] at canonical
    exact canonical
  · have cast : ((canonicalCurve p (jInvariant a b)).frobeniusTrace : ZMod ell) =
        -((SchoofTorsionRing.shortCurve a b).frobeniusTrace : ZMod ell) := by
      change ((shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))).frobeniusTrace : ZMod ell)=_
      rw [opposite,short_trace_agrees,Int.cast_neg]
    rw [cast] at canonical
    exact (SEAAtkinTraceSign59.neg_mem_candidates_iff ell _ _ order).mp canonical

end Cryptopals.SEAOriginalAtkinTrace59
