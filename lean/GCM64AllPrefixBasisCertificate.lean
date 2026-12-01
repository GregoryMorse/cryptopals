import PackedAffineHomogeneousCertificate
import GCM64OptimizedSelection

set_option autoImplicit false

/-! Every preferred or fixed forced-tag prefix has a bounded homogeneous
matrix. The computed packed solver's full output therefore passes the finite
basis certificate before the selector enters its retry branch. -/
namespace Cryptopals.GCM64AllPrefixBasisCertificate

open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCMLengthExtension

theorem prefix_matrix_bounded (rows : List Nat) (level : Level)
    (index : Fin (forced level * count rows)) :
    prefixRows rows level index < 2 ^ 2176 := by
  unfold prefixRows Cryptopals.GCM64PackedDependency.candidateEquation
  exact packBooleanRow_lt_two_pow _

theorem every_prefix_certificate_accepts (rows : List Nat)
    (level : Level) :
    Cryptopals.BinaryKernelCertificate.check (prefixRows rows level)
      (Cryptopals.PackedAffineHomogeneousCertificate.data 2176
        (prefixRows rows level)) = true :=
  Cryptopals.PackedAffineHomogeneousCertificate.check_generated
    2176 (prefixRows rows level) (prefix_matrix_bounded rows level)

end Cryptopals.GCM64AllPrefixBasisCertificate
