import GCM65WordBasis

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The 17 editable GCM field words span every binary-linear map from the
128-bit authentication key to the first 17 visible output bits. This is the
large-candidate counterpart of variable-size Moore interpolation. -/
namespace Cryptopals.GCM64ProjectedMapSurjective

open Cryptopals.GF128Rabin Cryptopals.GCMLengthExtension

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

noncomputable def sourceProjectedLinear
    (coefficients : Fin 17 → GF128Bit.Word) :
    GCMField →ₗ[ZMod 2] (Fin 17 → ZMod 2) :=
  firstSeventeenCoordinates.comp
    ((mooreLinear (fun i => wordToField (coefficients i))).comp
      fieldSquareLinear)

theorem sourceProjectedLinear_apply_word
    (coefficients : Fin 17 → GF128Bit.Word)
    (input : GF128Bit.Word) :
    sourceProjectedLinear coefficients (wordToField input) =
      firstSeventeenCoordinates
        (wordToField (sourceWordMap coefficients input)) := by
  change firstSeventeenCoordinates
      ((moorePolynomial (fun i => wordToField (coefficients i))).eval
        (wordToField input ^ 2)) =
    firstSeventeenCoordinates
      (wordToField (sourceWordMap coefficients input))
  rw [sourceWordMap_eq_moore_square]

theorem sourceProjectedLinear_basis_cell
    (coefficients : Fin 17 → GF128Bit.Word)
    (row : Fin 17) (inputBit : Fin 128) :
    sourceProjectedLinear coefficients
        (wordToField (inputBitWord inputBit)) row =
      bitMatrixMap coefficients row inputBit := by
  rw [sourceProjectedLinear_apply_word,
    firstSeventeenCoordinates_eq_lowBits]
  rfl

/-- Every binary-linear 17-output-bit law on GF(2^128) is realized by the
actual source-shaped seventeen-word GCM map. -/
theorem sourceProjectedLinear_surjective :
    Function.Surjective sourceProjectedLinear := by
  intro desired
  let pattern : Fin 17 → Fin 128 → ZMod 2 :=
    fun row inputBit =>
      desired (wordToField (inputBitWord inputBit)) row
  obtain ⟨coefficients, matched⟩ := bitMatrixMap_bijective.2 pattern
  refine ⟨coefficients, ?_⟩
  apply fieldBasis.ext
  intro fieldBit
  let inputBit : Fin 128 :=
    ⟨fieldBit.val,
      by simpa [GF128Polynomial.modulus_natDegree] using fieldBit.isLt⟩
  have basis : wordToField (inputBitWord inputBit) =
      fieldBasis fieldBit := inputBitWord_is_powerBasis fieldBit
  funext row
  have cell := congrFun (congrFun matched row) inputBit
  change bitMatrixMap coefficients row inputBit =
    desired (wordToField (inputBitWord inputBit)) row at cell
  rw [← basis]
  exact (sourceProjectedLinear_basis_cell coefficients row inputBit).trans cell

end Cryptopals.GCM64ProjectedMapSurjective
