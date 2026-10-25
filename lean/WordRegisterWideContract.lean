import WordRegisterWideFold

set_option autoImplicit false

/-! Compose the literal wide-fold state with the proved column bound,
including the following clear in the first three physical rotations. -/
namespace Cryptopals.WordRegisterWideContract

open WordRegisterMachine WordRegisterViews WordRegisterFiveViews WordFiveAddition WordSquareCrosses P256CarryLimb

theorem source_contract (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State)
    (within : Bounded6 (words6 state (mapping 2) (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)))
    (columnBound : pack6 (words6 state (mapping 2) (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)) <
      radix * radix ^ 4 + P256MontgomeryFold.prime) :
    let next := run radix (WordRegisterWideFold.code.map (WordRegisterRenaming.instruction mapping)) state
    Bounded5 (words5 next (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)) ∧ next.carry = 0 ∧
      pack5 (words5 next (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)) =
        WordMontgomeryReduction.step radix P256MontgomeryFold.prime
          (pack6 (words6 state (mapping 2) (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7))) ∧
      pack5 (words5 next (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)) < radix ^ 4 + P256MontgomeryFold.prime := by
  have source := WordRegisterWideFold.renamed_fold mapping low high state
  have law := P256WideMontgomeryFold.fold_contract _ within columnBound
  have words := congrArg Prod.fst source
  have flag := congrArg Prod.snd source
  have packed := congrArg pack5 words
  exact ⟨(congrArg Bounded5 words).mpr law.1, flag.trans law.2.1, packed.trans law.2.2.1,
    (congrArg (fun value => value < radix ^ 4 + P256MontgomeryFold.prime) packed).mpr law.2.2.2⟩

theorem cleared_contract (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State)
    (within : Bounded6 (words6 state (mapping 2) (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)))
    (columnBound : pack6 (words6 state (mapping 2) (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)) <
      radix * radix ^ 4 + P256MontgomeryFold.prime) :
    let next := run radix ((WordRegisterWideFold.code.map (WordRegisterRenaming.instruction mapping)) ++ [.clear (mapping 2)]) state
    Bounded6 (words6 next (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7) (mapping 2)) ∧
      pack6 (words6 next (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7) (mapping 2)) =
        WordMontgomeryReduction.step radix P256MontgomeryFold.prime
          (pack6 (words6 state (mapping 2) (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7))) ∧
      next.registers (mapping 2) = 0 ∧
      pack6 (words6 next (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7) (mapping 2)) < radix ^ 4 + P256MontgomeryFold.prime ∧
      next.carry = 0 := by
  let folded := run radix (WordRegisterWideFold.code.map (WordRegisterRenaming.instruction mapping)) state
  have law := source_contract mapping low high state within columnBound
  have extended := P256WideMontgomeryFold.extend_contract
    (words5 folded (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)) law.1
  have view := WordRegisterWideFold.cleared_view mapping folded
  have packed := (congrArg pack6 view).trans extended.2.1
  have bounded := (congrArg Bounded6 view).mpr extended.1
  dsimp only
  rw [run_append]
  have zero : (execute radix folded (.clear (mapping 2))).registers (mapping 2) = 0 := by
    simp only [execute, writeFlag, Function.update_self]
  exact ⟨bounded, packed.trans law.2.2.1, zero,
    (congrArg (fun value => value < radix ^ 4 + P256MontgomeryFold.prime) packed).mpr law.2.2.2, rfl⟩

end Cryptopals.WordRegisterWideContract
