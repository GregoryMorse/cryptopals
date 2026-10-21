import GCM65WordBasis

set_option autoImplicit false

/-! At the initial Challenge 64 round, the candidate space is the whole
128-bit field. The proved 2,176-by-2,176 source word-matrix bijection lets
the attacker prescribe the seventeenth output row arbitrarily while
zeroing the first sixteen rows on every candidate basis bit. -/
namespace Cryptopals.GCM64FullBasisFallback

open Cryptopals.GF128Rabin Cryptopals.GCMLengthExtension

private def suffixRow : Fin 17 := ⟨16, by decide⟩

private def firstSeventeenKeyBit (index : Fin 17) : Fin 128 :=
  ⟨index.val, by omega⟩

theorem full_basis_forced_sixteen_suffix_surjective
    (signature : Fin 128 → ZMod 2) :
    ∃ coefficients : Fin 17 → GF128Bit.Word,
      (∀ row : Fin 17, row.val < 16 → ∀ keyBit : Fin 128,
        bitMatrixMap coefficients row keyBit = 0) ∧
      (∀ keyBit : Fin 128,
        bitMatrixMap coefficients suffixRow keyBit = signature keyBit) := by
  let desired : Fin 17 → Fin 128 → ZMod 2 :=
    fun row keyBit => if row.val = 16 then signature keyBit else 0
  obtain ⟨coefficients, equal⟩ := bitMatrixMap_bijective.2 desired
  refine ⟨coefficients, ?_, ?_⟩
  · intro row low keyBit
    have different : row.val ≠ 16 := by omega
    have cell := congrFun (congrFun equal row) keyBit
    simpa [desired, different] using cell
  · intro keyBit
    have cell := congrFun (congrFun equal suffixRow) keyBit
    simpa [desired, suffixRow] using cell

/-- At the first round, there are seventeen tweaks that zero every forced
row yet yield the identity matrix of remaining-bit effects on seventeen
candidate basis bits. Later candidate subspaces need a separate rank proof. -/
theorem full_basis_has_seventeen_independent_suffix_effects :
    ∃ choices : Fin 17 → (Fin 17 → GF128Bit.Word),
      (∀ index row : Fin 17, row.val < 16 → ∀ keyBit : Fin 128,
        bitMatrixMap (choices index) row keyBit = 0) ∧
      (∀ index key : Fin 17,
        bitMatrixMap (choices index) suffixRow
          (firstSeventeenKeyBit key) = if index = key then 1 else 0) := by
  classical
  let pattern (index : Fin 17) : Fin 128 → ZMod 2 :=
    fun keyBit => if keyBit.val = index.val then 1 else 0
  have witness (index : Fin 17) :=
    full_basis_forced_sixteen_suffix_surjective (pattern index)
  let choices (index : Fin 17) := Classical.choose (witness index)
  refine ⟨choices, ?_, ?_⟩
  · intro index row low keyBit
    exact (Classical.choose_spec (witness index)).1 row low keyBit
  · intro index key
    have effect := (Classical.choose_spec (witness index)).2
      (firstSeventeenKeyBit key)
    change bitMatrixMap (choices index) suffixRow
      (firstSeventeenKeyBit key) =
        (if key.val = index.val then 1 else 0) at effect
    have same : (key.val = index.val) ↔ (index = key) := by
      constructor
      · intro equal
        exact Fin.ext equal.symm
      · intro equal
        exact congrArg Fin.val equal.symm
    simpa only [same] using effect

end Cryptopals.GCM64FullBasisFallback
