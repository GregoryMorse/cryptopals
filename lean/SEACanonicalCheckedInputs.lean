import SEACompiledCanonicalKernel59
import SEAQuotientDomain59
import SEAUnitCheckedPolynomial

set_option autoImplicit false
set_option Elab.async false

/-! The canonical source curve is genuinely defined in the whole eta
quotient whenever j differs from 1728. Its denominator is a mapped field
unit, even when the quotient has repeated factors or nilpotents. -/
namespace Cryptopals.SEACanonicalCheckedInputs

open Polynomial SEACompiledCanonicalKernel59 SEAEtaRationalExpression59
open SEAElkiesRationalKernel59 SEAUnitCheckedExpression59 SEAUnitCheckedPolynomial SEAQuotientDomain59

variable {F : Type*} [Field F]

noncomputable def scalars (fiber : Polynomial F) : F →+* AdjoinRoot fiber :=
  (AdjoinRoot.mk fiber).comp Polynomial.C

theorem checked_j (ell : Nat) (f : SEAEtaLocalizedNorm59.Coefficients ell →+* F)
    (fiber : Polynomial F) (j : F) :
    checkedValue (quotientMap f fiber j) (jArgument ell)=some (scalars fiber j) := by
  simp [jArgument,checkedValue,quotientMap,scalars]

theorem checked_eta (ell : Nat) (f : SEAEtaLocalizedNorm59.Coefficients ell →+* F)
    (fiber : Polynomial F) (j : F) :
    checkedValue (quotientMap f fiber j) (etaArgument ell)=some (AdjoinRoot.root fiber) := by
  simp only [etaArgument,checkedValue,quotientMap,RingHom.comp_apply,
    Polynomial.coe_mapRingHom,Polynomial.map_X,AdjoinRoot.mk_X]

theorem checked_natural (ell : Nat) (f : SEAEtaLocalizedNorm59.Coefficients ell →+* F)
    (fiber : Polynomial F) (j : F) (n : Nat) :
    checkedValue (quotientMap f fiber j) (.atom (n : SourceRing ell))=some (scalars fiber (n : F)) := by
  change some ((quotientMap f fiber j) (n : SourceRing ell))=some (scalars fiber (n : F))
  simp only [map_natCast]

theorem canonical_multiple (ell : Nat) (f : SEAEtaLocalizedNorm59.Coefficients ell →+* F)
    (fiber : Polynomial F) (j : F) (regular : j≠1728) (n : Nat) :
    checkedValue (quotientMap f fiber j) (-(Expression.atom (n : SourceRing ell))*jArgument ell/(jArgument ell-1728))=
      some (scalars fiber (-(n : F)*j/(j-1728))) := by
  let q := quotientMap f fiber j
  let c := scalars fiber
  have numerator := checked_mul q (-(Expression.atom (n : SourceRing ell))) (jArgument ell)
    (-(c (n : F))) (c j)
    (checked_neg q _ _ (checked_natural ell f fiber j n)) (checked_j ell f fiber j)
  have denominator := checked_sub q (jArgument ell) 1728 (c j) (c 1728)
    (checked_j ell f fiber j) (checked_natural ell f fiber j 1728)
  have unit : (c j-c 1728)*c ((j-1728)⁻¹)=1 := by
    rw [←map_sub,←map_mul,mul_inv_cancel₀ (sub_ne_zero.mpr regular),map_one]
  have result := checked_div q _ _ _ _ _ numerator denominator unit
  simpa only [div_eq_mul_inv,map_mul,map_neg,map_natCast] using result

theorem checked_source_a (ell : Nat) (f : SEAEtaLocalizedNorm59.Coefficients ell →+* F)
    (fiber : Polynomial F) (j : F) (regular : j≠1728) :
    checkedValue (quotientMap f fiber j) (sourceAExpression ell)=
      some (scalars fiber (-3*j/(j-1728))) :=
  canonical_multiple ell f fiber j regular 3

theorem checked_source_b (ell : Nat) (f : SEAEtaLocalizedNorm59.Coefficients ell →+* F)
    (fiber : Polynomial F) (j : F) (regular : j≠1728) :
    checkedValue (quotientMap f fiber j) (sourceBExpression ell)=
      some (scalars fiber (-2*j/(j-1728))) :=
  canonical_multiple ell f fiber j regular 2

end Cryptopals.SEACanonicalCheckedInputs
