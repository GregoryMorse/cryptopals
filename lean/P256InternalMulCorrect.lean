import P256InternalMulReduction
import P256InternalMulTail
import WordRegisterBounds
import P256MontgomeryBoundary

set_option autoImplicit false

/-! The complete literal internal multiplication program refines the
verified manual product/reduction, for all bounded raw input words. No
canonical-field or successful-execution premise is supplied. -/
namespace Cryptopals.P256InternalMulCorrect

open WordRegisterMachine P256CarryLimb P256InternalMulFolds

theorem program_partition : P256InternalMulProgram.program = P256InternalMulProduct.code ++
    P256InternalMulReduction.code ++ P256InternalMulProgram.finish := by
  simpa only [P256InternalMulProduct.code, P256InternalMulReduction.code, List.append_assoc]
    using P256InternalMulProgram.partition_exact

theorem source_contract (state : State)
    (leftBound : bounded (P256InternalMulRows.view state).high)
    (rightBound : bounded (P256InternalMulRows.view state).right) :
    let output := words (run radix P256InternalMulProgram.program state) 6 7 8 9
    bounded output ∧ pack output = WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime
      (WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4
        (pack (P256InternalMulRows.view state).high * pack (P256InternalMulRows.view state).right)) := by
  let product := run radix P256InternalMulProduct.code state
  let reduced := run radix P256InternalMulReduction.code product
  let output := words (run radix P256InternalMulProgram.finish reduced) 6 7 8 9
  have productLaw := P256InternalMulProduct.literal_product_contract state leftBound rightBound
  have reductionLaw := P256InternalMulReduction.source_contract product productLaw.1.1
  have highBound : bounded (words reduced 6 7 8 9) :=
    (congrArg bounded reductionLaw.2.2.2).mpr productLaw.1.2.1
  have tailLaw := P256InternalMulTail.finish_exact reduced reductionLaw.2.2.1 reductionLaw.1 highBound
  have source : output = P256MontgomeryFinish.reduce (words product 2 3 4 5) (words product 6 7 8 9) :=
    tailLaw.trans (congrArg₂ P256MontgomeryFinish.finish reductionLaw.2.1 reductionLaw.2.2.2)
  have result := P256MontgomeryFinish.reduce_contract (words product 2 3 4 5) (words product 6 7 8 9)
    productLaw.1.1 productLaw.1.2.1
  have outputBound : bounded output := (congrArg bounded source).mpr result.1
  have exactValue := (congrArg pack source).trans (result.2.trans
    (congrArg (fun input => WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime
      (WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 input)) productLaw.2.1))
  dsimp only
  rw [program_partition, run_append, run_append]
  exact ⟨outputBound, exactValue⟩

def initial (left right : Words) : State :=
  { registers := fun index =>
      if index = 6 then left.w0 else if index = 7 then left.w1 else
      if index = 8 then left.w2 else if index = 9 then left.w3 else
      if index = 10 then right.w0 else if index = 11 then right.w1 else
      if index = 12 then right.w2 else if index = 13 then right.w3 else 0,
    carry := 0 }

def multiply (left right : Words) : Words := words (run radix P256InternalMulProgram.program (initial left right)) 6 7 8 9

theorem input_views (left right : Words) :
    (P256InternalMulRows.view (initial left right)).high = left ∧
      (P256InternalMulRows.view (initial left right)).right = right := ⟨rfl, rfl⟩

theorem multiply_contract (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    bounded (multiply left right) ∧ pack (multiply left right) =
      WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime
        (WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 (pack left * pack right)) :=
  source_contract (initial left right) leftBound rightBound

theorem multiply_eq_manual (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    multiply left right = P256MontgomeryProduct.multiply left right := by
  have source := multiply_contract left right leftBound rightBound
  have manual := P256MontgomeryProduct.multiply_contract left right leftBound rightBound
  exact LimbSourceLayout.pack_injective (multiply left right) (P256MontgomeryProduct.multiply left right)
    source.1 manual.1 (source.2.trans manual.2.symm)

theorem canonical_output (left right : Words) (leftBound : bounded left) (rightBound : bounded right)
    (leftCanonical : pack left < P256MontgomeryFold.prime) (rightCanonical : pack right < P256MontgomeryFold.prime) :
    pack (multiply left right) < P256MontgomeryFold.prime := by
  rw [multiply_eq_manual left right leftBound rightBound]
  exact P256MontgomeryProduct.multiply_canonical left right leftBound rightBound leftCanonical rightCanonical

theorem raw_residue (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    radix ^ 4 * pack (multiply left right) ≡ pack left * pack right [MOD P256MontgomeryFold.prime] := by
  rw [multiply_eq_manual left right leftBound rightBound]
  exact P256MontgomeryProduct.multiply_modEq left right leftBound rightBound

set_option maxRecDepth 4096 in
theorem source_operands_checked : WordRegisterBounds.codeCheck radix P256InternalMulProgram.program = true := by rfl

theorem initial_bound (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    WordRegisterBounds.Bounded radix (initial left right) := by
  refine ⟨?_, by change (0 : Nat) ≤ 1; decide⟩
  intro index
  dsimp only [initial]
  split_ifs <;> first
    | exact leftBound.1
    | exact leftBound.2.1
    | exact leftBound.2.2.1
    | exact leftBound.2.2.2
    | exact rightBound.1
    | exact rightBound.2.1
    | exact rightBound.2.2.1
    | exact rightBound.2.2.2
    | exact (by decide : 0 < radix)

theorem every_prefix_bounded (state : State) (within : WordRegisterBounds.Bounded radix state) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256InternalMulProgram.program.take count) state) :=
  WordRegisterBounds.prefix_bound radix state P256InternalMulProgram.program count (by decide) within source_operands_checked

theorem multiply_prefix_bounded (left right : Words) (leftBound : bounded left) (rightBound : bounded right) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256InternalMulProgram.program.take count) (initial left right)) :=
  every_prefix_bounded (initial left right) (initial_bound left right leftBound rightBound) count

theorem raw_canonical_iff (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    pack (multiply left right) < P256MontgomeryFold.prime ↔
      WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 (pack left * pack right) < 2 * P256MontgomeryFold.prime := by
  rw [multiply_eq_manual left right leftBound rightBound]
  exact P256MontgomeryProduct.multiply_canonical_iff left right leftBound rightBound

theorem literal_boundary_noncanonical : P256MontgomeryFold.prime ≤
    pack (multiply (unpack P256MontgomeryBoundary.left) (unpack P256MontgomeryBoundary.right)) := by
  rw [multiply_eq_manual (unpack P256MontgomeryBoundary.left) (unpack P256MontgomeryBoundary.right)
    (unpack_bounded _) (unpack_bounded _)]
  exact P256MontgomeryBoundary.manual_boundary_noncanonical

end Cryptopals.P256InternalMulCorrect
