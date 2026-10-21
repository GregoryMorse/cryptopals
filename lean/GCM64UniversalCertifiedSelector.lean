import GCM64CertifiedExplicitWindow
import GCM64HostSignatureRows

set_option autoImplicit false

/-! The fixed sixteen-bit fallback has a universal rank-seventeen public
window after a complete packed nullspace certificate has been checked. -/
namespace Cryptopals.GCM64UniversalCertifiedSelector

open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64CertifiedExplicitWindow
open Cryptopals.GF128Rabin

theorem certified_fallback_finds_seventeen {candidateCount freeCount : Nat}
    (atLeastTwo : 2 ≤ candidateCount)
    (candidates : Fin candidateCount → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => wordToField (candidates index)))
    (vectors : Fin freeCount → Nat)
    (freeColumns : Fin freeCount → Fin 2176)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (annihilates : ∀ index row,
      Cryptopals.GCMLengthExtension.manualPackedDot 2176
        (forcedRows candidates row) (vectors index) = 0)
    (identity : ∀ i j : Fin freeCount,
      (vectors i).testBit (freeColumns j).val = decide (i = j))
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (unpackRows (forcedRows candidates)))) +
        freeCount = 2176) :
    17 ≤ (Cryptopals.GCM64ExplicitSpan.explicitGreedy ∅ {0}
      ((List.ofFn (fun index : Fin freeCount => unpack (vectors index))).map
        (residualEffect candidates))).card := by
  obtain ⟨choices, slots, forced, signature⟩ :=
    Cryptopals.GCM64UniversalWordWindow.universal_seventeen_effect_window
      atLeastTwo candidates independent
  have forcedZero : ∀ index,
      rowMap (unpackRows (forcedRows candidates))
        (packedWitness choices index) = 0 := by
    intro index
    exact packed_universal_forced_zero candidates choices forced index
  have independentEffects : LinearIndependent (ZMod 2)
      (residualEffect candidates ∘ packedWitness choices) :=
    packed_universal_residual_independent candidates choices slots forced signature
  exact packed_certificate_explicit_window
    (forcedRows candidates) vectors freeColumns bounded annihilates
    identity dimension (residualEffect candidates)
    (packedWitness choices) forcedZero independentEffects

end Cryptopals.GCM64UniversalCertifiedSelector
