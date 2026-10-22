import Rsa39SourceCursor
import Rsa39SourceRawTable

/-!
The sequential source sampler's all-rejected branch is exactly the
preallocated 256-word table event, even though a successful execution reads
only a prefix of that table.
-/

namespace Cryptopals.Rsa39CursorTable

open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39SourceRawTable

theorem sourceValue_eq_table (bound cursor width : Nat)
    (bytes : Nat → Fin 256) (attempt : Fin 256) :
    sourceValue bound bytes (cursor + attempt.val * width) width =
      (sourceRawTableEquiv cursor width
        (fun index => bytes index.val) attempt).val %
          2^(Nat.size bound) := by
  rw [sourceValue, sourceWord,
    sourceRawTableEquiv_apply_source]
  congr 1
  unfold Cryptopals.Rsa39ByteFoldEquiv.foldFinBytes
  congr 1
  congr 1
  funext coordinate
  congr 1
  simp [Nat.mul_comm, Nat.add_left_comm, Nat.add_comm]

def rawRejectionTable (bound width : Nat) :
    Finset (Fin 256 → Fin (256^width)) :=
  Finset.univ.filter (fun table =>
    ∀ attempt : Fin 256,
      bound ≤ (table attempt).val % 2^(Nat.size bound))

theorem sampleLoop_none_iff_raw_rejection_table
    (bound width cursor : Nat) (bytes : Nat → Fin 256) :
    (sampleLoop bound width bytes 256 cursor).1 = none ↔
      sourceRawTableEquiv cursor width
        (fun index => bytes index.val) ∈
          rawRejectionTable bound width := by
  rw [sampleLoop_none_iff_all_rejected]
  simp only [rawRejectionTable, Finset.mem_filter,
    Finset.mem_univ, true_and]
  constructor
  · intro hAll attempt
    rw [← sourceValue_eq_table]
    exact hAll attempt.val attempt.isLt
  · intro hAll attempt hAttempt
    have h := hAll (⟨attempt, hAttempt⟩ : Fin 256)
    rwa [← sourceValue_eq_table] at h

end Cryptopals.Rsa39CursorTable
