import GCM64PackedSignatureSpan

set_option autoImplicit false

/-! The no-hash reference for the source's explicit XOR-span fallback.
Duplicates are harmless: membership and the set of represented XOR values
are exactly those of the finite-set mathematical controller. -/
namespace Cryptopals.GCM65ManualSpanReference65

open Cryptopals.GCM64PackedSignatureSpan

def listStep (span : List Nat) (signature : Nat) : List Nat :=
  span ++ span.map (fun old => old ^^^ signature)

def listSpan (signatures : List Nat) : List Nat :=
  signatures.foldl listStep [0]

theorem list_step_set (span : List Nat) (signature : Nat) :
    (listStep span signature).toFinset = packedStep span.toFinset signature := by
  ext value
  simp [listStep, packedStep, List.mem_toFinset, List.mem_map, Finset.mem_union, Finset.mem_image]

theorem list_step_length (span : List Nat) (signature : Nat) :
    (listStep span signature).length = 2 * span.length := by
  simp [listStep, List.length_append, List.length_map]
  omega

theorem fold_set (signatures span : List Nat) :
    (signatures.foldl listStep span).toFinset =
      signatures.foldl packedStep span.toFinset := by
  induction signatures generalizing span with
  | nil => rfl
  | cons signature rest ih =>
      simp only [List.foldl_cons]
      rw [ih, list_step_set]

theorem list_span_set (signatures : List Nat) :
    (listSpan signatures).toFinset = packedSpan signatures := by
  simpa [listSpan, packedSpan] using fold_set signatures [0]

theorem fold_length (signatures span : List Nat) :
    (signatures.foldl listStep span).length =
      2 ^ signatures.length * span.length := by
  induction signatures generalizing span with
  | nil => simp
  | cons signature rest ih =>
      simp only [List.foldl_cons, List.length_cons]
      rw [ih, list_step_length]
      ring

theorem list_span_length (signatures : List Nat) :
    (listSpan signatures).length = 2 ^ signatures.length := by
  simpa [listSpan] using fold_length signatures [0]

theorem list_span_length_le_65536 (signatures : List Nat)
    (selected : signatures.length <= 16) :
    (listSpan signatures).length <= 65536 := by
  rw [list_span_length]
  exact (Nat.pow_le_pow_right (by decide) selected).trans (by decide)

theorem lookup_iff_packed (signatures : List Nat) (value : Nat) :
    value ∈ listSpan signatures ↔ value ∈ packedSpan signatures := by
  rw [← list_span_set]
  simp

end Cryptopals.GCM65ManualSpanReference65
