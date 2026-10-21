import GCM65WordBasis

set_option autoImplicit false

/-! The final Challenge 64 zero-key test scans single editable bits. A
nonzero candidate key always has a detectable effect among the first
power group's 128 bits, and already in the first of the 32 tag rows. -/
namespace Cryptopals.GCM64ProbeExistence

open Cryptopals.GF128Rabin Cryptopals.GCMLengthExtension

private def firstOutput : Fin GF128Polynomial.modulus.natDegree :=
  ⟨0, by rw [GF128Polynomial.modulus_natDegree]; decide⟩

private def firstTagBit : Fin 17 := ⟨0, by decide⟩

private def firstPower : Fin 17 := ⟨0, by decide⟩

/-- For every nonzero candidate `H`, one of the host's 128 single-bit
edits in the first power group changes the first GHASH output bit. -/
theorem nonzero_key_has_single_bit_probe
    (candidate : GF128Bit.Word) (nonzero : candidate ≠ 0) :
    ∃ bit : Fin 128,
      lowCoordinate firstTagBit
        (wordColumn firstPower (inputBitWord bit) candidate) ≠ 0 := by
  let h := wordToField candidate
  have hNonzero : h ≠ 0 := by
    intro zero
    exact nonzero ((wordToField_eq_zero_iff candidate).mp zero)
  let c := h ^ 2
  have cNonzero : c ≠ 0 := pow_ne_zero _ hNonzero
  let f : GCMField →ₗ[ZMod 2] ZMod 2 :=
    (fieldBasis.coord firstOutput).comp (LinearMap.mulRight (ZMod 2) c)
  by_contra none
  have allBasis : ∀ j : Fin GF128Polynomial.modulus.natDegree,
      f (fieldBasis j) = 0 := by
    intro j
    let bit : Fin 128 :=
      ⟨j.val, by simpa [GF128Polynomial.modulus_natDegree] using j.isLt⟩
    have observed : lowCoordinate firstTagBit
        (wordColumn firstPower (inputBitWord bit) candidate) = 0 :=
      by
        by_contra different
        exact none ⟨bit, different⟩
    have coordinate :
        fieldBasis.coord firstOutput
          (wordToField (wordColumn firstPower (inputBitWord bit) candidate)) = 0 := by
      change GF128Polynomial.bitCoeff
        ((wordColumn firstPower (inputBitWord bit) candidate).getLsbD 0) = 0
        at observed
      exact (fieldCoordinate_eq_wordBit _ firstOutput).trans observed
    change fieldBasis.coord firstOutput (fieldBasis j * c) = 0
    rw [← inputBitWord_is_powerBasis j]
    simpa [c, h, f, wordColumn_refines_field, firstPower] using coordinate
  have fZero : f = 0 := by
    apply fieldBasis.ext
    exact allBasis
  have value : f (fieldBasis firstOutput * c⁻¹) = 1 := by
    simp [f, LinearMap.comp_apply, mul_assoc, inv_mul_cancel₀ cNonzero]
  have zeroValue := congrArg
    (fun map : GCMField →ₗ[ZMod 2] ZMod 2 =>
      map (fieldBasis firstOutput * c⁻¹)) fZero
  simp [value] at zeroValue

end Cryptopals.GCM64ProbeExistence
