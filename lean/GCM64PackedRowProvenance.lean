import GCM64PackedBasisCertificate
import GCM64RowProvenanceCertificate

/-! The packed host certificate checks each pivot row against an explicit XOR
of source rows. This file joins that check, both identity minors, and the
manual packed-dot check to the exact abstract nullspace theorem. -/
namespace Cryptopals.GCM64PackedRowProvenance

open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64RowProvenanceCertificate
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64PackedGrayWindow
open Cryptopals.GCMLengthExtension

set_option maxRecDepth 10000

/-- Packed XOR is pointwise addition in the modeled binary vector space. -/
theorem unpack_xor (left right : Nat) :
    unpack (left ^^^ right) = unpack left + unpack right := by
  funext bit
  simp only [unpack, Pi.add_apply, Nat.testBit_xor]
  cases left.testBit bit.val <;> cases right.testBit bit.val <;> decide

/-- Recompute a derived row from the source rows selected by a provenance
bit mask, in the same left-to-right source order as the host checker. -/
def xorSelected {rowCount : Nat} (rows : Fin rowCount → Nat)
    (mask : Nat) : Nat :=
  (List.ofFn fun row : Fin rowCount =>
    if mask.testBit row.val then rows row else 0).foldr Nat.xor 0

theorem unpack_foldr_xor (values : List Nat) :
    unpack (values.foldr Nat.xor 0) = (values.map unpack).sum := by
  induction values with
  | nil =>
      funext bit
      simp [unpack]
  | cons value tail inductionHypothesis =>
      simp [unpack_xor, inductionHypothesis]

theorem unpack_xorSelected {rowCount : Nat}
    (rows : Fin rowCount → Nat) (mask : Nat) :
    unpack (xorSelected rows mask) =
      combinedRows (unpackRows rows)
        (fun _ source => if mask.testBit source.val then 1 else 0)
        (0 : Fin 1) := by
  unfold xorSelected
  rw [unpack_foldr_xor]
  funext bit
  rw [List.map_ofFn, List.sum_ofFn]
  simp only [Finset.sum_apply, Function.comp_def]
  change (∑ row : Fin rowCount,
    unpack (if mask.testBit row.val then rows row else 0) bit) =
    ∑ row : Fin rowCount,
      (if mask.testBit row.val then 1 else 0) * unpack (rows row) bit
  apply Finset.sum_congr rfl
  intro row _
  cases mask.testBit row.val <;> simp [unpack]

/-- A complete packed rank/nullity certificate needs no trusted second
Gaussian elimination. The row-combination premise is exactly the relation
checked by the hosts' provenance masks and source-row XOR loop. -/
theorem packed_provenance_onehot_spans_kernel
    {rowCount rank freeCount : Nat}
    (rows : Fin rowCount → Nat)
    (vectors : Fin freeCount → Nat)
    (freeColumns : Fin freeCount → Fin 2176)
    (pivotRows : Fin rank → Nat)
    (pivotColumns : Fin rank → Fin 2176)
    (provenance : Fin rank → Nat)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (annihilates : ∀ index row,
      manualPackedDot 2176 (rows row) (vectors index) = 0)
    (freeIdentity : ∀ i j : Fin freeCount,
      (vectors i).testBit (freeColumns j).val = decide (i = j))
    (pivotCombination : ∀ i,
      pivotRows i = xorSelected rows (provenance i))
    (pivotIdentity : ∀ i j : Fin rank,
      (pivotRows i).testBit (pivotColumns j).val = decide (i = j))
    (count : rank + freeCount = 2176) :
    Submodule.span (ZMod 2)
      (Set.range (fun index => unpack (vectors index))) =
        LinearMap.ker (rowMap (unpackRows rows)) := by
  refine provenance_and_onehot_kernel_basis (unpackRows rows)
    (fun pivot source => if (provenance pivot).testBit source.val then 1 else 0)
    pivotColumns ?_ (fun index => unpack (vectors index)) ?_ ?_ count
  · intro i j
    have represented :=
      congrFun (unpack_xorSelected rows (provenance i)) (pivotColumns j)
    change unpack (xorSelected rows (provenance i)) (pivotColumns j) =
      (∑ source : Fin rowCount,
        (if (provenance i).testBit source.val then 1 else 0) *
          unpack (rows source) (pivotColumns j)) at represented
    change (∑ source : Fin rowCount,
      (if (provenance i).testBit source.val then 1 else 0) *
        unpack (rows source) (pivotColumns j)) = _
    rw [← represented, ← pivotCombination i]
    simp [unpack, pivotIdentity]
  · intro index
    exact (unpacked_kernel_iff rows (vectors index) (bounded index)).mpr
      (annihilates index)
  · exact packed_onehot_minor_independent vectors freeColumns freeIdentity

end Cryptopals.GCM64PackedRowProvenance
