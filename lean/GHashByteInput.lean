import ByteBlock128
import GHashFraming

set_option autoImplicit false

/-! Ordinary GHASH on two raw byte strings. Padding is applied independently
to the two inputs. The multiplier and result use polynomial-bit order. -/
namespace Cryptopals.GHashByteInput

open GF128Bit GF128Rabin GHashFraming
open ByteBlock128 (Byte blocks block_count)

def fromBytes (base : Word) (associated message : List Byte) : Option (Word × Nat) := do
  let footer ← encodeLengthBlock associated.length message.length
  pure (wordFold base (blocks associated ++ blocks message ++ [footer]) (0, 0))

theorem from_bytes_accepts (base : Word) (associated message : List Byte) :
    (∃ report, fromBytes base associated message = some report) ↔
      8 * associated.length < 2 ^ 64 ∧ 8 * message.length < 2 ^ 64 := by
  rw [← length_block_exists associated.length message.length]
  cases encoded : encodeLengthBlock associated.length message.length <;> simp [fromBytes, encoded]

theorem from_bytes_exact (base : Word) (associated message : List Byte) (report : Word × Nat)
    (evaluated : fromBytes base associated message = some report) :
    ∃ footer : Word, encodeLengthBlock associated.length message.length = some footer ∧
      (footer.toNat / 2 ^ 64 = 8 * associated.length ∧
        footer.toNat % 2 ^ 64 = 8 * message.length) ∧
      let polynomial := blockPolynomial
        ((blocks associated ++ blocks message ++ [footer]).map transmittedBlockToField)
      report.2 = (associated.length + 15) / 16 + (message.length + 15) / 16 + 1 ∧
        polynomial.coeff 1 = transmittedBlockToField footer ∧
        wordToField report.1 = polynomial.eval (wordToField base) := by
  cases encoded : encodeLengthBlock associated.length message.length with
  | none => simp [fromBytes, encoded] at evaluated
  | some footer =>
    have same : wordFold base (blocks associated ++ blocks message ++ [footer]) (0, 0) = report := by
      simpa [fromBytes, encoded] using evaluated
    subst report
    have exactFrame := frame_spec base footer (blocks associated) (blocks message)
      associated.length message.length encoded
    refine ⟨footer, rfl, length_block_exact _ _ footer encoded, ?_⟩
    simpa only [block_count] using exactFrame.2

end Cryptopals.GHashByteInput
