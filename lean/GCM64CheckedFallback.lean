import GCM64SourceWindowCertificate
import BinaryKernelCertificate

set_option autoImplicit false
set_option maxRecDepth 10000

/-! An accepted source-shaped homogeneous basis certificate is sufficient
    for the fixed-prefix fallback, independent of how the basis was found. -/
namespace Cryptopals.GCM64CheckedFallback

open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.BinaryKernelCertificate

theorem checked_fallback_valid (rows : List Nat)
    (active : 2 ≤ count rows) {rank nullity : Nat}
    (data : Data (16 * count rows) 2176 rank nullity)
    (accepted : check (forcedRows (vectors rows)) data = true) :
    Cryptopals.GCM64OptimizedSelection.Valid rows
      (Cryptopals.GCM64SourceWindowCertificate.proposal rows data.vectors) := by
  have checks := (check_iff (forcedRows (vectors rows)) data).mp accepted
  rcases checks with ⟨dimension, _, _, _, _, vectorChecks, zeroChecks⟩
  have actualDimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap
        (unpackRows (forcedRows (vectors rows))))) + nullity = 2176 := by
    change Module.finrank (ZMod 2)
      (LinearMap.range (rowMap
        (fun row => unpackBits 2176 (forcedRows (vectors rows) row)))) +
          nullity = 2176
    rw [checked_rank_exact (forcedRows (vectors rows)) data accepted]
    exact dimension
  exact Cryptopals.GCM64SourceWindowCertificate.valid_of_certified_basis
    rows active data.vectors data.free
    (fun index => (vectorChecks index).1)
    zeroChecks
    (fun left right => (vectorChecks left).2 right)
    actualDimension

end Cryptopals.GCM64CheckedFallback
