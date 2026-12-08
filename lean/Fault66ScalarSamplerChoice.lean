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

theorem good_raw_values_card :
    (Cryptopals.Rsa39FirstPrimeLaw.goodValues
      (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound)).card =
        keyBound := by
  classical
  have image :
      (Finset.univ : Finset (Fin keyBound)).image rawOfKey =
        Cryptopals.Rsa39FirstPrimeLaw.goodValues
          (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound) := by
    ext raw
    constructor
    · intro member
      obtain ⟨key, _, equal⟩ := Finset.mem_image.mp member
      subst raw
      exact Finset.mem_filter.mpr
        ⟨Finset.mem_univ _, raw_of_key_good key⟩
    · intro member
      have good := (Finset.mem_filter.mp member).2
      have accepted : raw.val < keyBound := by
        change decide (raw.val % rawUpper < keyBound) = true at good
        simpa [Nat.mod_eq_of_lt raw.isLt] using good
      obtain ⟨key, equal⟩ := every_accepted_raw_is_key raw accepted
      exact Finset.mem_image.mpr ⟨key, Finset.mem_univ _, equal⟩
  calc
    (Cryptopals.Rsa39FirstPrimeLaw.goodValues
        (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound)).card =
        ((Finset.univ : Finset (Fin keyBound)).image rawOfKey).card := by
      rw [image]
    _ = (Finset.univ : Finset (Fin keyBound)).card :=
      Finset.card_image_of_injective _ raw_of_key_injective
    _ = keyBound := by simp

/-- Conditional on at least one accepted raw word, each nonzero scalar
label has exactly a `1/keyBound` share of the 256-word tables. -/
theorem accepted_key_exact_conditional_count (key : Fin keyBound) :
    keyBound *
      (Cryptopals.Rsa39FirstPrimeLaw.outputEvent
        (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound)
        256 (rawOfKey key)).card =
      (Cryptopals.Rsa39FirstPrimeLaw.successEvent
        (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound)
        256).card := by
  have count := Cryptopals.Rsa39FirstPrimeLaw.successEvent_card
    (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound)
    256 (rawOfKey key) (raw_of_key_good key)
  rw [good_raw_values_card] at count
  exact count.symm

end Cryptopals.Fault66ScalarSamplerChoice
