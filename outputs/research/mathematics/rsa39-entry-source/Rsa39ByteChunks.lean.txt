import Mathlib.Order.Interval.Finset.Nat
import Mathlib.Logic.Equiv.Fin.Basic

/-!
An exact partition of the next `256 * width` bytes into 256 successive
equal-width raw sampler words. The equivalence is positional: interval
indices are ordered, then split into quotient/remainder attempt coordinates.
-/

namespace Cryptopals.Rsa39ByteChunks

def intervalEquiv (offset count : Nat) :
    Fin count ≃ Finset.Ico offset (offset + count) where
  toFun index :=
    ⟨offset + index.val, by
      simp only [Finset.mem_Ico]
      omega⟩
  invFun index :=
    ⟨index.val - offset, by
      have hRange := Finset.mem_Ico.mp index.property
      omega⟩
  left_inv index := by
    apply Fin.ext
    dsimp
    omega
  right_inv index := by
    apply Subtype.ext
    dsimp
    have hRange := Finset.mem_Ico.mp index.property
    omega

def byteChunkEquiv (offset width : Nat) :
    (Finset.Ico offset (offset + 256 * width) → Fin 256) ≃
      (Fin 256 → Fin width → Fin 256) := by
  let eIndex : (Fin 256 × Fin width) ≃
      (Finset.Ico offset (offset + 256 * width)) :=
    finProdFinEquiv.trans (intervalEquiv offset (256 * width))
  exact (Equiv.piCongrLeft'
    (fun _ : Finset.Ico offset (offset + 256 * width) => Fin 256)
    eIndex.symm).trans
      (Equiv.curry (Fin 256) (Fin width) (Fin 256))

theorem byteChunkEquiv_apply (offset width : Nat)
    (bytes : Finset.Ico offset (offset + 256 * width) → Fin 256)
    (attempt : Fin 256) (coordinate : Fin width) :
    byteChunkEquiv offset width bytes attempt coordinate =
      bytes ⟨offset + (coordinate.val + width * attempt.val), by
        simp only [Finset.mem_Ico]
        have hBound : width * (attempt.val + 1) ≤ width * 256 :=
          Nat.mul_le_mul_left width (Nat.succ_le_of_lt attempt.isLt)
        have hNext : width * (attempt.val + 1) =
            width * attempt.val + width := by simp [Nat.mul_add]
        omega⟩ := by
  rfl

end Cryptopals.Rsa39ByteChunks
