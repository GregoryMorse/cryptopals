import SEARegularCyclicKernel59
import SEAAcceptedOriginalKernel59
import SEAHostKernelScale59

set_option autoImplicit false
set_option maxHeartbeats 2800000

/-! The regular proposal's direct original-curve ODE kernel is cyclic,
including nonsquare coordinate scales. A square root is used only inside
the proof's algebraic closure; the native target and kernel use no root. -/
namespace Cryptopals.SEARegularOriginalKernel59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaRationalExpression59 SEAEtaExpressionNaturality59
open SEAEtaCanonicalModel59 SEACanonicalCurveTransport59 SEAUnscaledKernel59
open SEAEtaRationalDirection59 SEAEtaRegularProgram59 SEARegularCompiledKernel59
open SEARegularCyclicKernel59 SEAElkiesCyclicKernel SEACyclicKernelFrobenius59
open SEAFieldHostKernel59 SEAHostKernelScale59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

noncomputable def specializedKernel {F : Type*} [Field F] (ell terms : Nat)
    (f : Coefficients ell →+* F) (x y : F) : Polynomial F := kernel ell terms (evaluation f x y)

noncomputable def nativeKernel {F : Type*} [Field F] (ell terms : Nat)
    (f : Coefficients ell →+* F) (a b x : F) : Polynomial F :=
  let v := evaluation f x (jInvariant a b)
  let q := coordinateScale a b
  hostKernel ((ell-1)/2) ell a b
    (value v (targetA (relation ell terms) ell (SEAEtaParameters.sourceS ell))/q^2)
    (value v (targetB (relation ell terms) ell (SEAEtaParameters.sourceS ell))/q^3)
    (value v (coordinateSum (relation ell terms) ell (SEAEtaParameters.sourceS ell))/q)

theorem native_kernel_monic_degree {F : Type*} [Field F] (ell terms : Nat)
    (f : Coefficients ell →+* F) (a b x : F) :
    (nativeKernel ell terms f a b x).Monic ∧ (nativeKernel ell terms f a b x).natDegree=(ell-1)/2 := by
  let K := nativeKernel ell terms f a b x
  let d := (ell-1)/2
  have bound : K.natDegree≤d := by
    dsimp only [K,nativeKernel,hostKernel]
    apply Polynomial.natDegree_sum_le_of_forall_le
    intro n hn
    exact (Polynomial.natDegree_monomial_le _).trans (by have := Finset.mem_range.mp hn; omega)
  have top : K.coeff d=1 := by
    dsimp only [K,nativeKernel]
    rw [host_kernel_coefficient,SEAElkiesKernelSeriesExtraction.kernel_leading_coefficient_one]
  exact ⟨Polynomial.monic_of_natDegree_le_of_coeff_eq_one d bound top,
    Polynomial.natDegree_eq_of_le_of_coeff_ne_zero bound (by rw [top]; exact one_ne_zero)⟩

theorem specialized_kernel_map {F E : Type*} [Field F] [Field E] (ell terms : Nat)
    (f : Coefficients ell →+* F) (sigma : F →+* E) (x y : F) :
    (specializedKernel ell terms f x y).map sigma=
      specializedKernel ell terms (sigma.comp f) (sigma x) (sigma y) := by
  apply Polynomial.ext
  intro degree
  rw [Polynomial.coeff_map]
  change sigma ((kernel ell terms (evaluation f x y)).coeff degree)=
    (kernel ell terms (evaluation (sigma.comp f) (sigma x) (sigma y))).coeff degree
  rw [← evaluated_kernel_coefficient,← evaluated_kernel_coefficient,map_expression_value]
  have naturality := nested_evaluation_comp sigma f x y
  change sigma.comp (evaluation f x y)=evaluation (sigma.comp f) (sigma x) (sigma y) at naturality
  rw [naturality]

theorem acceptance_map_iff {F E : Type*} [Field F] [Field E] (ell terms : Nat)
    (f : Coefficients ell →+* F) (sigma : F →+* E) (x y : F) :
    Good (evaluation (sigma.comp f) (sigma x) (sigma y)) (branchWitness ell terms) ↔
      Good (evaluation f x y) (branchWitness ell terms) := by
  have naturality := nested_evaluation_comp sigma f x y
  change sigma.comp (evaluation f x y)=evaluation (sigma.comp f) (sigma x) (sigma y) at naturality
  rw [← naturality]
  exact good_comp_iff _ sigma _

theorem unscale_is_direct {F : Type*} [Field F] [NeZero (2:F)] [NeZero (3:F)]
    (ell terms : Nat) (f : Coefficients ell →+* F) (a b x : F)
    (smooth : cubicDiscriminant a b≠0) (aNZ : a≠0) (bNZ : b≠0) :
    unscale (coordinateScale a b) ((ell-1)/2) (specializedKernel ell terms f x (jInvariant a b))=
      nativeKernel ell terms f a b x := by
  have qNZ := coordinate_scale_nonzero a b aNZ bNZ
  unfold specializedKernel kernel nativeKernel
  rw [(source_values ell f x (jInvariant a b)).1,(source_values ell f x (jInvariant a b)).2,
    canonical_a_is_scaled a b smooth bNZ,canonical_b_is_scaled a b smooth bNZ]
  have multiplySquare (v : F) : coordinateScale a b^2*(v/coordinateScale a b^2)=v := by field_simp [qNZ]
  have multiplyCube (v : F) : coordinateScale a b^3*(v/coordinateScale a b^3)=v := by field_simp [qNZ]
  have multiplyScale (v : F) : coordinateScale a b*(v/coordinateScale a b)=v := by field_simp [qNZ]
  convert host_kernel_unscale (coordinateScale a b) a b _ _ _ qNZ ((ell-1)/2) ell using 1;
    simp only [multiplySquare,multiplyCube,multiplyScale]

variable (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

theorem accepted_original_kernel (zeta : Complexˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNZ : a≠0) (bNZ : b≠0)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (evaluation f x (jInvariant a b)) (branchWitness ell terms)) :
    ∃ P : ((SchoofTorsionRing.shortCurve a b)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (nativeKernel ell terms f a b x).map (algebraMap (ZMod p) (Ω p))=cyclicKernel Point.xCoord P ((ell-1)/2) := by
  let embed : ZMod p →+* Ω p := algebraMap (ZMod p) (Ω p)
  let f' := embed.comp f
  let a' := embed a
  let b' := embed b
  have : NeZero (2:ZMod p) := ⟨small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  have : NeZero (3:ZMod p) := ⟨small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  have : NeZero (2:Ω p) := ⟨small_integer_nonzero ell f' 2 (by omega) (by omega)⟩
  have : NeZero (3:Ω p) := ⟨small_integer_nonzero ell f' 3 (by omega) (by omega)⟩
  have : (QuadraticTwistCount.shortCurve a b).IsElliptic := by
    change (SchoofTorsionRing.shortCurve a b).IsElliptic
    infer_instance
  have aNZ' : a'≠0 := by intro zero; exact aNZ (embed.injective (by simpa only [map_zero] using zero))
  have bNZ' : b'≠0 := by intro zero; exact bNZ (embed.injective (by simpa only [map_zero] using zero))
  have : (QuadraticTwistCount.shortCurve a' b').IsElliptic := by
    change (SchoofTorsionRing.shortCurve (embed a) (embed b)).IsElliptic
    rw [← SEAAcceptedOriginalKernel59.base_short_curve]
    infer_instance
  have smooth := short_curve_cubic_discriminant_nonzero a' b'
  have root' : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a' b')).IsRoot (embed x) := by
    rw [← SEAAcceptedOriginalKernel59.map_j_invariant embed a b]
    exact root_map ell terms f embed x (jInvariant a b) root
  have accepted' : Good (evaluation f' (embed x) (jInvariant a' b')) (branchWitness ell terms) := by
    rw [← SEAAcceptedOriginalKernel59.map_j_invariant embed a b]
    exact (acceptance_map_iff ell terms f embed x (jInvariant a b)).mpr accepted
  obtain ⟨Q,order,kernelQ⟩ := accepted_kernel_is_cyclic zeta ell terms primitive large f' (embed x) (jInvariant a' b') root' accepted'
  have qNZ := coordinate_scale_nonzero a' b' aNZ' bNZ'
  obtain ⟨u,uRoot⟩ := IsAlgClosed.exists_pow_nat_eq (coordinateScale a' b') (show 0<2 by decide)
  have uNZ : u≠0 := by intro zero; exact qNZ (by simpa only [zero,zero_pow (by decide : 2≠0)] using uRoot.symm)
  let unit : (Ω p)ˣ := Units.mk0 u uNZ
  have unitRoot : (unit:Ω p)^2=coordinateScale a' b' := uRoot
  let e := canonicalPointScale a' b' smooth bNZ' unit unitRoot
  rw [SEAAcceptedOriginalKernel59.base_short_curve]
  refine ⟨e.symm Q,(e.symm.addOrderOf_eq Q).trans order,?_⟩
  rw [← unscale_is_direct ell terms f a b x (short_curve_cubic_discriminant_nonzero a b) aNZ bNZ,
    unscale_map,specialized_kernel_map,SEAAcceptedOriginalKernel59.map_coordinate_scale,
    SEAAcceptedOriginalKernel59.map_j_invariant]
  change unscale (coordinateScale a' b') ((ell-1)/2) (kernel ell terms (evaluation f' (embed x) (jInvariant a' b')))=_
  rw [kernelQ]
  exact canonical_kernel_unscale_back a' b' smooth aNZ' bNZ' unit unitRoot Q ((ell-1)/2)

end Cryptopals.SEARegularOriginalKernel59
