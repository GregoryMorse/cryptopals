import SEAElkiesScanGroupMeaning
import SEAFreshMembershipMeaning
import SEAElkiesEigenvalue

set_option autoImplicit false
set_option Elab.async false

/-! A returned concrete scan has the signed eigenvalue meaning. The
post-scan membership check supplies exact prime order; its acceptance is
used only in these meaning theorems, never as a premise of scan costs. -/
namespace Cryptopals.SEAElkiesScanEigenvalue

open SchoofPointRuntime SchoofPointScheduleBounds SchoofPairPowerMeaning SchoofFixedCanonicalArrays
open SEAElkiesSignedRowMeaning (atPoint)
open SEAElkiesScanGroupMeaning SchoofProjectiveScale QuadraticTwistCount

abbrev Point := SEAElkiesScanProgram.Point

variable {p height width : Nat} [Fact (Nat.Prime p)]
variable {K : Type*} [Field K] [DecidableEq K]

theorem actual_eigenvalue (ctx : Context p height width) (hom : ZMod p →+* K) (x y a b : K)
    [(shortCurve a b).IsElliptic] (twoNonzero : (2:K)≠0)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (ell : Nat) (positive : 3 ≤ ell) (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (coefficient : polyAt p hom x input=a)
    (frobenius seed : Point) (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (target base : Certified a b) (targetMeaning : atPoint hom x y frobenius=target.raw)
    (baseMeaning : atPoint hom x y seed=base.raw) (order : addOrderOf (decoded base)=ell)
    (state : Runtime) (valid : Valid ctx state) (value : Nat)
    (returned : (SEAElkiesScanSelection.execute ctx ell low leading input frobenius seed state).result=.ok (some value)) :
    decoded target=value • decoded base := by
  have selected := SEAElkiesScanFieldMeaning.actual_selected_field ctx hom x y root curve ell positive low leading input inputBound frobenius seed hf hs state valid value returned
  rw [coefficient,targetMeaning,baseMeaning,field_scan_group ell a b twoNonzero target base] at selected
  have sound := scan_sound (decoded base) (decoded target) ell order 1 ((ell-1)/2)
    (by omega) [] (by simp)
  simp only [one_nsmul] at sound
  apply sound value
  change value ∈ groupScan ell (decoded target) (decoded base) (SEAElkiesScanControl.indices ell) (decoded base) []
  rw [selected]
  simp

theorem membership_eigenvalue (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K) (a b : Int)
    [(shortCurve (a:K) (b:K)).IsElliptic] (twoNonzero : (2:K)≠0)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (ell : Nat) (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (coefficient : polyAt p hom x input=(a:K))
    (originalLow : List Int)
    (membership : (SEAFreshMembershipWork.compute ctx.csharp p a b ell (some originalLow)).result=some true)
    (kernelRoot : (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p (SEAKernelGcdRawFinish.kernel originalLow))).eval₂ hom x=0)
    (onCurve : (shortCurve (a:K) (b:K)).Nonsingular x y)
    (frobenius seed : Point) (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (target : Certified (a:K) (b:K)) (targetMeaning : atPoint hom x y frobenius=target.raw)
    (baseMeaning : atPoint hom x y seed=(affineCertified (a:K) (b:K) x y onCurve).raw)
    (state : Runtime) (valid : Valid ctx state) (value : Nat)
    (returned : (SEAElkiesScanSelection.execute ctx ell low leading input frobenius seed state).result=.ok (some value)) :
    decoded target=value • WeierstrassCurve.Affine.Point.some x y onCurve := by
  have ready := ((SEAFreshMembershipWork.accepted_iff_division_factor ctx.csharp p a b ell originalLow).mp membership).1
  have domain := (SEAMembershipHeaderWork.accepted_iff ctx.csharp p ell).mp ready
  have order := SEAFreshMembershipMeaning.accepted_root_exact_order ctx.csharp p a b ell originalLow membership hom x y onCurve kernelRoot
  have eigen := actual_eigenvalue ctx hom x y (a:K) (b:K) twoNonzero root curve ell domain.2.1 low leading input inputBound coefficient
    frobenius seed hf hs target (affineCertified (a:K) (b:K) x y onCurve) targetMeaning baseMeaning
    (by simpa only [decoded_affineCertified] using order) state valid value returned
  simpa only [decoded_affineCertified] using eigen

theorem membership_trace (ctx : Context p height width) (x y : K) (a b : Int)
    [Algebra (ZMod p) K] [CharP K p]
    [(shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    [(shortCurve (a:K) (b:K)).IsElliptic]
    (root : (denote p (ctx.initial++[1])).eval₂ (algebraMap (ZMod p) K) x=0)
    (curve : y*y=polyAt p (algebraMap (ZMod p) K) x ctx.cubic)
    (ell : Nat) (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input)
    (coefficient : polyAt p (algebraMap (ZMod p) K) x input=(a:K)) (originalLow : List Int)
    (membership : (SEAFreshMembershipWork.compute ctx.csharp p a b ell (some originalLow)).result=some true)
    (kernelRoot : (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p (SEAKernelGcdRawFinish.kernel originalLow))).eval₂
      (algebraMap (ZMod p) K) x=0)
    (onCurve : (shortCurve (a:K) (b:K)).Nonsingular x y)
    (frobenius seed : Point) (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (targetMeaning : atPoint (algebraMap (ZMod p) K) x y frobenius=⟨x^p,y^p,1⟩)
    (baseMeaning : atPoint (algebraMap (ZMod p) K) x y seed=⟨x,y,1⟩)
    (state : Runtime) (valid : Valid ctx state) (value : Nat)
    (returned : (SEAElkiesScanSelection.execute ctx ell low leading input frobenius seed state).result=.ok (some value)) :
    letI : Fact (Nat.Prime ell) := ⟨((SEAMembershipHeaderWork.accepted_iff ctx.csharp p ell).mp
      (((SEAFreshMembershipWork.accepted_iff_division_factor ctx.csharp p a b ell originalLow).mp membership).1)).2.2.1⟩
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod ell)=(value:ZMod ell)+(p:ZMod ell)/(value:ZMod ell) := by
  have ready := ((SEAFreshMembershipWork.accepted_iff_division_factor ctx.csharp p a b ell originalLow).mp membership).1
  have domain := (SEAMembershipHeaderWork.accepted_iff ctx.csharp p ell).mp ready
  let _ : Fact (Nat.Prime ell) := ⟨domain.2.2.1⟩
  have twoNonzero : (2:K)≠0 := by
    intro zero
    have divides := (CharP.cast_eq_zero_iff K p 2).mp zero
    have small := Nat.le_of_dvd (by decide : 0<2) divides
    omega
  have order := SEAFreshMembershipMeaning.accepted_root_exact_order ctx.csharp p a b ell originalLow membership
    (algebraMap (ZMod p) K) x y onCurve kernelRoot
  have eigen := membership_eigenvalue ctx (algebraMap (ZMod p) K) x y a b twoNonzero root curve ell low leading input inputBound coefficient
    originalLow membership kernelRoot onCurve frobenius seed hf hs (frobeniusCertified a b p x y onCurve)
    targetMeaning baseMeaning state valid value returned
  rw [decoded_frobeniusCertified,decoded_affineCertified] at eigen
  have distinct : (p:ZMod ell)≠0 := by
    intro zero
    exact domain.2.2.2 (Nat.mod_eq_zero_of_dvd ((CharP.cast_eq_zero_iff (ZMod ell) ell p).mp zero))
  have eigenInt : SchoofFrobeniusPoint.shortCurveFrobenius a b p
      (WeierstrassCurve.Affine.Point.some x y onCurve)=(value:Int) • WeierstrassCurve.Affine.Point.some x y onCurve := by
    simpa only [natCast_zsmul] using eigen
  simpa only [Int.cast_natCast] using SEAElkiesEigenvalue.short_curve_trace_from_signed_eigenvalue p ell a b
    (WeierstrassCurve.Affine.Point.some x y onCurve) (value:Int) order eigenInt distinct

end Cryptopals.SEAElkiesScanEigenvalue
