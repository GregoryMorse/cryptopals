import SEAHostKernelScale59
import SEACanonicalLiteralKernel59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! Compose the exact literal proposal weights with full host kernel
reconstruction. Canonical unscaling is therefore the direct native
program on the original coefficients, over every admissible field. -/
namespace Cryptopals.SEANativeKernelScale59

open Polynomial SEAHostKernelScale59 SEAUnscaledKernel59 SEAFieldHostKernel59
open SEAElkiesProposalProgram59 SEAElkiesProposalScale59 SEACanonicalLiteralKernel59
open SEAEtaCanonicalModel59

variable {A F : Type*} [CommRing A] [Field F]

theorem native_kernel_unscale (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : ℕ) (q a b g : F) (nonzero : q≠0) :
    unscale q ((ell-1)/2) (nativeKernel coefficients P ell s (q^2*a) (q^3*b) g)=
      nativeKernel coefficients P ell s a b g := by
  unfold nativeKernel
  rw [literal_proposal_scale coefficients P ell s q a b g nonzero]
  exact host_kernel_unscale q a b _ _ _ nonzero ((ell-1)/2) ell

theorem canonical_native_kernel_unscale [NeZero (2:F)] [NeZero (3:F)]
    (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A) (ell s : ℕ) (a b g : F)
    (smooth : cubicDiscriminant a b≠0) (aNonzero : a≠0) (bNonzero : b≠0) :
    unscale (coordinateScale a b) ((ell-1)/2)
        (nativeKernel coefficients P ell s (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b)) g)=
      nativeKernel coefficients P ell s a b g := by
  rw [canonical_a_is_scaled a b smooth bNonzero, canonical_b_is_scaled a b smooth bNonzero]
  exact native_kernel_unscale coefficients P ell s (coordinateScale a b) a b g
    (coordinate_scale_nonzero a b aNonzero bNonzero)

end Cryptopals.SEANativeKernelScale59
