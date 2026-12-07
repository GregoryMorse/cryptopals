import Fault66UniformScalarSampler

set_option autoImplicit false

/-! The accepted 125-bit raw label is exactly a key in the finite scalar
choice space used by the source-shaped ideal trial. This is a finite
exchangeability result; it makes no assertion about host entropy. -/
namespace Cryptopals.Fault66ScalarSamplerChoice

private abbrev half : Nat := 2 ^ 124
private abbrev rawUpper : Nat := 2 * half
private abbrev keyBound : Nat :=
  Cryptopals.Fault66UniformScalarSampler.scalarBound

def rawOfKey (key : Fin keyBound) : Fin rawUpper :=
  ⟨key.val, lt_of_lt_of_le key.isLt
    Cryptopals.Fault66UniformScalarSampler.scalar_bound_range.2⟩

theorem raw_of_key_injective : Function.Injective rawOfKey := by
  intro first second equal
  have values : (rawOfKey first).val = (rawOfKey second).val :=
    congrArg (fun raw : Fin rawUpper => raw.val) equal
  exact Fin.ext (by simpa [rawOfKey] using values)

theorem every_accepted_raw_is_key (raw : Fin rawUpper)
    (accepted : raw.val < keyBound) :
    ∃ key : Fin keyBound, rawOfKey key = raw := by
  refine ⟨⟨raw.val, accepted⟩, ?_⟩
  exact Fin.ext rfl

theorem raw_of_key_good (key : Fin keyBound) :
    Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound
      (rawOfKey key) = true := by
  change decide (key.val % rawUpper < keyBound) = true
  rw [Nat.mod_eq_of_lt (lt_of_lt_of_le key.isLt
    Cryptopals.Fault66UniformScalarSampler.scalar_bound_range.2)]
  simp [key.isLt]

theorem accepted_key_events_equiprobable (first second : Fin keyBound) :
    (Cryptopals.Rsa39FirstPrimeLaw.outputEvent
      (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound)
      256 (rawOfKey first)).card =
    (Cryptopals.Rsa39FirstPrimeLaw.outputEvent
      (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound)
      256 (rawOfKey second)).card := by
  exact Cryptopals.Rsa39FirstPrimeLaw.all_good_outputs_equiprobable
    (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound)
    256 (rawOfKey first) (rawOfKey second)
    (raw_of_key_good first) (raw_of_key_good second)

end Cryptopals.Fault66ScalarSamplerChoice
