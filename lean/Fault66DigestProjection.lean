import Fault66IdealOutcomeCount
import Mathlib.Logic.Equiv.Fin.Basic
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The fixed-framing host reads the first eight SHA-256 digest bytes as a
big-endian 64-bit word and tests that word modulo 64. This finite projection
has exactly `2^58` preimages per six-bit outcome. It proves preservation of
uniformity *if* the 64-bit word is uniform; it does not assert that fixed
SHA-256 outputs or outputs at adaptive inputs are uniform. -/
namespace Cryptopals.Fault66DigestProjection

private abbrev HighWord := Fin (2 ^ 58)
private abbrev Word64 := Fin ((2 ^ 58) * 64)
private abbrev Sample := Cryptopals.Fault66IdealOutcomeCount.Sample

def sample (word : Word64) : Sample :=
  (finProdFinEquiv.symm word).2

def combine (high : HighWord) (low : Sample) : Word64 :=
  finProdFinEquiv (high, low)

theorem sample_eq_mod (word : Word64) :
    sample word = Fin.ofNat 64 word.val := by
  rfl

theorem word_count : Fintype.card Word64 = 2 ^ 64 := by
  norm_num [Word64]

theorem sample_combine (high : HighWord) (low : Sample) :
    sample (combine high low) = low := by
  simp [sample, combine]

def fiberEquiv (low : Sample) :
    {word : Word64 // sample word = low} ≃ HighWord where
  toFun word := (finProdFinEquiv.symm word.val).1
  invFun high := ⟨combine high low, sample_combine high low⟩
  left_inv word := by
    apply Subtype.ext
    apply (finProdFinEquiv.symm).injective
    apply Prod.ext
    · simp [combine]
    · simpa [combine, sample] using word.property.symm
  right_inv high := by
    simp [combine]

theorem sample_fiber_count (low : Sample) :
    Fintype.card {word : Word64 // sample word = low} = 2 ^ 58 := by
  rw [Fintype.card_congr (fiberEquiv low)]
  simp [HighWord]

end Cryptopals.Fault66DigestProjection
