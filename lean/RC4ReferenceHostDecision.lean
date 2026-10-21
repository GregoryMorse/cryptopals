import RC4ReferenceIntegerModel

/-! A wrong maximum or a missing runner-up margin forces a rival close
    to the true plaintext in the underlying keystream histogram. -/
namespace Cryptopals.RC4ReferenceHostDecision

abbrev Byte := Fin 256

def certificate (ciphertextCounts referenceCount : Byte → Nat)
    (n : Nat) (selected : Byte) : Prop :=
  ∀ rival ≠ selected,
    RC4ReferenceIntegerModel.hostScore
        ciphertextCounts referenceCount rival + 2 * (n : Int) * 8193 <
      RC4ReferenceIntegerModel.hostScore
        ciphertextCounts referenceCount selected

theorem wrong_or_no_certificate_covered
    (counts referenceCount : Byte → Nat) (plaintext selected : Byte)
    (n : Nat)
    (maximal : ∀ candidate,
      RC4ReferenceIntegerModel.hostScore
          (RC4Likelihood.shifted counts plaintext) referenceCount candidate ≤
        RC4ReferenceIntegerModel.hostScore
          (RC4Likelihood.shifted counts plaintext) referenceCount selected)
    (bad : selected ≠ plaintext ∨
      ¬certificate (RC4Likelihood.shifted counts plaintext)
        referenceCount n selected) :
    ∃ delta : Byte, delta ≠ 0 ∧
      RC4ReferenceIntegerModel.hostScore counts referenceCount 0 ≤
        RC4ReferenceIntegerModel.hostScore counts referenceCount delta +
          2 * (n : Int) * 8193 := by
  have hthreshold : (0 : Int) ≤ 2 * (n : Int) * 8193 := by positivity
  by_cases wrong : selected ≠ plaintext
  · let delta : Byte := selected ^^^ plaintext
    have nonzero : delta ≠ 0 := by
      intro zero
      have same := congrArg (fun value : Byte => value ^^^ plaintext) zero
      have equal : selected = plaintext := by
        have left : (selected ^^^ plaintext) ^^^ plaintext = selected := by
          simp [Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self]
        have right : (0 : Byte) ^^^ plaintext = plaintext := by
          simp [Fin.xor_comm]
        simpa only [delta, left, right] using same
      exact wrong equal
    refine ⟨delta, nonzero, ?_⟩
    have h := maximal plaintext
    simp only [RC4ReferenceIntegerModel.host_score_shift,
      Fin.xor_self] at h
    dsimp [delta]
    linarith
  · have equal : selected = plaintext := Classical.not_not.mp wrong
    have noCertificate :
        ¬certificate (RC4Likelihood.shifted counts plaintext)
          referenceCount n selected := by
      rcases bad with unequal | missing
      · exact False.elim (wrong unequal)
      · exact missing
    subst selected
    unfold certificate at noCertificate
    push Not at noCertificate
    obtain ⟨rival, nonzero, small⟩ := noCertificate
    let delta : Byte := rival ^^^ plaintext
    have delta_nonzero : delta ≠ 0 := by
      intro zero
      have same := congrArg (fun value : Byte => value ^^^ plaintext) zero
      have equal : rival = plaintext := by
        have left : (rival ^^^ plaintext) ^^^ plaintext = rival := by
          simp [Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self]
        have right : (0 : Byte) ^^^ plaintext = plaintext := by
          simp [Fin.xor_comm]
        simpa only [delta, left, right] using same
      exact nonzero equal
    refine ⟨delta, delta_nonzero, ?_⟩
    simp only [RC4ReferenceIntegerModel.host_score_shift,
      Fin.xor_self] at small
    exact small

end Cryptopals.RC4ReferenceHostDecision
