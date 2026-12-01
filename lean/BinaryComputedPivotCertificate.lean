import BinaryKernelCertificate

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Build the pivot half of the finite kernel certificate from the computed
full-width row reducer. The kernel half may come from any certified solver of
the same source system; equal pivot choices are unnecessary. -/
namespace Cryptopals.BinaryComputedPivotCertificate

open Cryptopals.BinaryKernelCertificate
open Cryptopals.BinaryProvenanceReplay
open Cryptopals.CompleteBinaryController
open Cryptopals.GCM64PackedSignatureSpan

def computedData {rows width nullity : Nat} (source : Fin rows → Nat)
    (free : Fin nullity → Fin width) (vectors : Fin nullity → Nat) :
    Data rows width (result width source).rank nullity where
  pivots := fun index => (result width source).pivots.get index
  pivotRows := fun index => (result width source).matrix
    (Fin.castLE (result_prefix width source).rankBound index)
  provenance := pivotMask width source
  free := free
  vectors := vectors

theorem computed_check {rows width nullity : Nat} (source : Fin rows → Nat)
    (free : Fin nullity → Fin width) (vectors : Fin nullity → Nat)
    (sourceBound : ∀ row, source row < 2 ^ width)
    (dimension : (result width source).rank + nullity = width)
    (freeNodup : (List.ofFn (fun index => (free index).val)).Nodup)
    (vectorBound : ∀ index, vectors index < 2 ^ width)
    (freeMinor : ∀ index other,
      (vectors index).testBit (free other).val = decide (index = other))
    (kernel : ∀ index row,
      Cryptopals.GCMLengthExtension.manualPackedDot width
        (source row) (vectors index) = 0) :
    check source (computedData source free vectors) = true := by
  apply (check_iff source (computedData source free vectors)).mpr
  refine ⟨dimension, sourceBound, ?_, ?_, freeNodup, ?_, kernel⟩
  · intro index
    let active : Fin (Cryptopals.BinaryInputPreparation.kept width source).length :=
      Fin.castLE (result_prefix width source).rankBound index
    refine ⟨result_bounded width source active,
      pivot_mask_bounded width source index, ?_, ?_⟩
    · exact replay_result width source sourceBound active
    · intro other
      have minor := result_unit_minor width source other.val other.isLt active
      change (if ((result width source).matrix active).testBit
          ((result width source).pivots.get other).val then (1 : ZMod 2) else 0) =
        (if active.val = other.val then 1 else 0) at minor
      have pivotMinor :
          (if ((result width source).matrix active).testBit
            ((result width source).pivots.get other).val then (1 : ZMod 2) else 0) =
            (if index = other then 1 else 0) := by
        simpa [show active.val = index.val by rfl, Fin.ext_iff] using minor
      by_cases bit : ((result width source).matrix active).testBit
          ((result width source).pivots.get other).val
      · by_cases eq : index = other <;>
          simp [computedData, active, bit, eq] at pivotMinor ⊢ <;>
          exact pivotMinor
      · by_cases eq : index = other <;>
          simp [computedData, active, bit, eq] at pivotMinor ⊢ <;>
          exact pivotMinor
  · apply List.nodup_ofFn.mpr
    intro left right same
    have entries : (result width source).pivots.get left =
        (result width source).pivots.get right := Fin.ext same
    exact (result_pivots_nodup width source).injective_get entries
  · intro index
    exact ⟨vectorBound index, freeMinor index⟩

end Cryptopals.BinaryComputedPivotCertificate
