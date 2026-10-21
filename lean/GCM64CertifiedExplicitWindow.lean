import GCM64ExplicitSpan
import GCM64PackedBasisCertificate

set_option autoImplicit false

/-! Compose the host-checkable packed nullspace certificate with the
explicit-span selector. The two remaining inputs are the forced-zero and
independent-public-effect properties of the universal source edits. -/
namespace Cryptopals.GCM64CertifiedExplicitWindow

open Cryptopals.GCM64ExplicitSpan
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64RrefNullspace

theorem packed_certificate_explicit_window {rowCount freeCount : Nat}
    (rows : Fin rowCount → Nat) (vectors : Fin freeCount → Nat)
    (freeColumns : Fin freeCount → Fin 2176)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (annihilates : ∀ index row,
      Cryptopals.GCMLengthExtension.manualPackedDot 2176
        (rows row) (vectors index) = 0)
    (identity : ∀ i j : Fin freeCount,
      (vectors i).testBit (freeColumns j).val = decide (i = j))
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (unpackRows rows))) + freeCount = 2176)
    {W : Type*} [AddCommGroup W] [Module (ZMod 2) W] [DecidableEq W]
    (effect : (Fin 2176 → ZMod 2) →ₗ[ZMod 2] W)
    (witness : Fin 17 → Fin 2176 → ZMod 2)
    (forcedZero : ∀ index, rowMap (unpackRows rows) (witness index) = 0)
    (independent : LinearIndependent (ZMod 2) (effect ∘ witness)) :
    17 ≤ (explicitGreedy ∅ {0}
      ((List.ofFn (fun index : Fin freeCount => unpack (vectors index))).map effect)).card := by
  let basis : Fin freeCount → Fin 2176 → ZMod 2 :=
    fun index => unpack (vectors index)
  have spans := packed_onehot_certificate_spans_kernel rows vectors
    freeColumns bounded annihilates identity dimension
  have rangeEq : ((List.ofFn basis).toFinset : Set (Fin 2176 → ZMod 2)) =
      Set.range basis := by
    ext value
    simp
  have covered : ∀ index,
      witness index ∈ Submodule.span (ZMod 2)
        ((List.ofFn basis).toFinset : Set (Fin 2176 → ZMod 2)) := by
    intro index
    rw [rangeEq, spans]
    exact forcedZero index
  exact explicitGreedy_finds_seventeen effect (List.ofFn basis)
    witness covered independent

end Cryptopals.GCM64CertifiedExplicitWindow
