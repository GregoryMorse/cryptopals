import P256PublicMulColumns
import P256PublicMulFolds
import P256PublicMulFrames

set_option autoImplicit false

/-! Each actual product-column/reduction pair has the exact interleaved
integer meaning and supplies the zero sixth word for the next column. -/
namespace Cryptopals.P256PublicMulStages

open WordRegisterMachine WordRegisterViews WordRegisterFiveViews WordFiveAddition WordSquareCrosses P256CarryLimb P256PublicMulFrames

theorem first_facts (input : Words) (right : Nat) (actual : Words6) (within : bounded input) (rightBound : right < radix)
    (source : actual = WordProductColumn.firstColumn input right) :
    Bounded6 actual ∧ pack6 actual = pack input * right ∧ pack6 actual < radix * radix ^ 4 + P256MontgomeryFold.prime := by
  have law := WordProductColumn.first_contract input right within rightBound
  have value := (congrArg pack6 source).trans law.2
  have limit := WordInterleavedMontgomery.column_bound radix P256MontgomeryFold.prime (radix ^ 4)
    (pack input) 0 right (by decide) (pack_lt_radix_four input within) (by decide) rightBound
  exact ⟨(congrArg Bounded6 source).mpr law.1, value,
    (congrArg (fun n => n < radix * radix ^ 4 + P256MontgomeryFold.prime) value).mpr (by simpa only [Nat.zero_add] using limit)⟩

theorem column_facts (input : Words) (right : Nat) (old actual : Words6) (within : bounded input) (rightBound : right < radix)
    (oldBound : Bounded6 old) (topZero : old.w5 = 0) (accBound : pack6 old < radix ^ 4 + P256MontgomeryFold.prime)
    (source : actual = (WordProductColumn.column input right old).1) :
    Bounded6 actual ∧ pack6 actual = pack6 old + pack input * right ∧ pack6 actual < radix * radix ^ 4 + P256MontgomeryFold.prime := by
  have law := WordProductColumn.column_contract input right old within rightBound oldBound topZero
  have value := (congrArg pack6 source).trans law.2.2
  have limit := WordInterleavedMontgomery.column_bound radix P256MontgomeryFold.prime (radix ^ 4)
    (pack input) (pack6 old) right (by decide) (pack_lt_radix_four input within) accBound rightBound
  exact ⟨(congrArg Bounded6 source).mpr law.1, value,
    (congrArg (fun n => n < radix * radix ^ 4 + P256MontgomeryFold.prime) value).mpr limit⟩

theorem stage0_contract (state : State) (within : bounded (words4 state 15 16 17 18)) (rightBound : state.registers 19 < radix) :
    let next := run radix stage0 state
    Bounded6 (words6 next 5 6 7 8 9 4) ∧ pack6 (words6 next 5 6 7 8 9 4) =
      WordMontgomeryReduction.step radix P256MontgomeryFold.prime (pack (words4 state 15 16 17 18) * state.registers 19) ∧
      next.registers 4 = 0 ∧ pack6 (words6 next 5 6 7 8 9 4) < radix ^ 4 + P256MontgomeryFold.prime ∧ next.carry = 0 := by
  let product := run radix P256PublicMulProgram.row0 state
  have row := P256PublicMulColumns.row0_exact state
  have facts := first_facts (words4 state 15 16 17 18) (state.registers 19) (words6 product 4 5 6 7 8 9)
    within rightBound (congrArg Prod.fst row)
  have law := P256PublicMulFolds.fold0_contract product facts.1 facts.2.2
  dsimp only
  rw [stage0, run_append]
  exact ⟨law.1, law.2.1.trans (congrArg (WordMontgomeryReduction.step radix P256MontgomeryFold.prime) facts.2.1),
    law.2.2.1, law.2.2.2.1, law.2.2.2.2⟩

theorem stage1_contract (state : State) (within : bounded (words4 state 15 16 17 18)) (rightBound : state.registers 20 < radix)
    (oldBound : Bounded6 (words6 state 5 6 7 8 9 4)) (topZero : state.registers 4 = 0)
    (accBound : pack6 (words6 state 5 6 7 8 9 4) < radix ^ 4 + P256MontgomeryFold.prime) :
    let next := run radix stage1 state
    Bounded6 (words6 next 6 7 8 9 4 5) ∧ pack6 (words6 next 6 7 8 9 4 5) =
      WordMontgomeryReduction.step radix P256MontgomeryFold.prime
        (pack6 (words6 state 5 6 7 8 9 4) + pack (words4 state 15 16 17 18) * state.registers 20) ∧
      next.registers 5 = 0 ∧ pack6 (words6 next 6 7 8 9 4 5) < radix ^ 4 + P256MontgomeryFold.prime ∧ next.carry = 0 := by
  let product := run radix P256PublicMulProgram.row1 state
  have row := P256PublicMulColumns.row1_exact state topZero
  have facts := column_facts (words4 state 15 16 17 18) (state.registers 20) (words6 state 5 6 7 8 9 4)
    (words6 product 5 6 7 8 9 4) within rightBound oldBound topZero accBound (congrArg Prod.fst row)
  have law := P256PublicMulFolds.fold1_contract product facts.1 facts.2.2
  dsimp only
  rw [stage1, run_append]
  exact ⟨law.1, law.2.1.trans (congrArg (WordMontgomeryReduction.step radix P256MontgomeryFold.prime) facts.2.1),
    law.2.2.1, law.2.2.2.1, law.2.2.2.2⟩

theorem stage2_contract (state : State) (within : bounded (words4 state 15 16 17 18)) (rightBound : state.registers 21 < radix)
    (oldBound : Bounded6 (words6 state 6 7 8 9 4 5)) (topZero : state.registers 5 = 0)
    (accBound : pack6 (words6 state 6 7 8 9 4 5) < radix ^ 4 + P256MontgomeryFold.prime) :
    let next := run radix stage2 state
    Bounded6 (words6 next 7 8 9 4 5 6) ∧ pack6 (words6 next 7 8 9 4 5 6) =
      WordMontgomeryReduction.step radix P256MontgomeryFold.prime
        (pack6 (words6 state 6 7 8 9 4 5) + pack (words4 state 15 16 17 18) * state.registers 21) ∧
      next.registers 6 = 0 ∧ pack6 (words6 next 7 8 9 4 5 6) < radix ^ 4 + P256MontgomeryFold.prime ∧ next.carry = 0 := by
  let product := run radix P256PublicMulProgram.row2 state
  have row := P256PublicMulColumns.row2_exact state topZero
  have facts := column_facts (words4 state 15 16 17 18) (state.registers 21) (words6 state 6 7 8 9 4 5)
    (words6 product 6 7 8 9 4 5) within rightBound oldBound topZero accBound (congrArg Prod.fst row)
  have law := P256PublicMulFolds.fold2_contract product facts.1 facts.2.2
  dsimp only
  rw [stage2, run_append]
  exact ⟨law.1, law.2.1.trans (congrArg (WordMontgomeryReduction.step radix P256MontgomeryFold.prime) facts.2.1),
    law.2.2.1, law.2.2.2.1, law.2.2.2.2⟩

theorem stage3_contract (state : State) (within : bounded (words4 state 15 16 17 18)) (rightBound : state.registers 22 < radix)
    (oldBound : Bounded6 (words6 state 7 8 9 4 5 6)) (topZero : state.registers 6 = 0)
    (accBound : pack6 (words6 state 7 8 9 4 5 6) < radix ^ 4 + P256MontgomeryFold.prime) :
    let next := run radix stage3 state
    Bounded5 (words5 next 8 9 4 5 6) ∧ next.carry = 0 ∧ pack5 (words5 next 8 9 4 5 6) =
      WordMontgomeryReduction.step radix P256MontgomeryFold.prime
        (pack6 (words6 state 7 8 9 4 5 6) + pack (words4 state 15 16 17 18) * state.registers 22) ∧
      pack5 (words5 next 8 9 4 5 6) < radix ^ 4 + P256MontgomeryFold.prime := by
  let product := run radix P256PublicMulProgram.row3 state
  have row := P256PublicMulColumns.row3_exact state topZero
  have facts := column_facts (words4 state 15 16 17 18) (state.registers 22) (words6 state 7 8 9 4 5 6)
    (words6 product 7 8 9 4 5 6) within rightBound oldBound topZero accBound (congrArg Prod.fst row)
  have law := P256PublicMulFolds.fold3_contract product facts.1 facts.2.2
  dsimp only
  rw [stage3, run_append]
  exact ⟨law.1, law.2.1, law.2.2.1.trans (congrArg (WordMontgomeryReduction.step radix P256MontgomeryFold.prime) facts.2.1), law.2.2.2⟩

end Cryptopals.P256PublicMulStages
