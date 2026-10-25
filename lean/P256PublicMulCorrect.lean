import P256PublicMulPrefix
import P256PublicMulSelector
import P256InternalMulCorrect

set_option autoImplicit false

/-! Complete public multiplication: all 162 interleaved instructions
return exactly the manual Montgomery product for every bounded raw input.
The two literal multiplication routes agree word for word. -/
namespace Cryptopals.P256PublicMulCorrect

open WordRegisterMachine WordRegisterViews P256CarryLimb

theorem stores_exact (state : State) :
    words4 (run radix P256PublicMulProgram.stores state) 23 24 25 26 = words4 state 8 9 4 5 := by
  simp [P256PublicMulProgram.stores, run, execute, WordRegisterMachine.read, put, words4]

theorem source_contract (state : State) (leftBound : bounded (words4 state 15 16 17 18))
    (rightBound : bounded (words4 state 19 20 21 22)) :
    let output := words4 (run radix P256PublicMulProgram.program state) 23 24 25 26
    bounded output ∧ pack output = WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime
      (WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4
        (pack (words4 state 15 16 17 18) * pack (words4 state 19 20 21 22))) := by
  let reduced := run radix P256PublicMulPrefix.code state
  have reduction := P256PublicMulPrefix.source_contract state leftBound rightBound
  have selected := P256PublicMulSelector.source_contract reduced reduction.1 reduction.2.2.2
  have value := selected.2.trans (congrArg (WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime) reduction.2.2.1)
  dsimp only
  rw [P256PublicMulPrefix.program_partition, run_append, run_append, stores_exact]
  exact ⟨selected.1, value⟩

def initial (left right : Words) : State :=
  { registers := fun index =>
      if index = 15 then left.w0 else if index = 16 then left.w1 else
      if index = 17 then left.w2 else if index = 18 then left.w3 else
      if index = 19 then right.w0 else if index = 20 then right.w1 else
      if index = 21 then right.w2 else if index = 22 then right.w3 else 0,
    carry := 0 }

def multiply (left right : Words) : Words :=
  words4 (run radix P256PublicMulProgram.program (initial left right)) 23 24 25 26

theorem input_views (left right : Words) :
    words4 (initial left right) 15 16 17 18 = left ∧ words4 (initial left right) 19 20 21 22 = right := ⟨rfl, rfl⟩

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

theorem routes_agree (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    multiply left right = P256InternalMulCorrect.multiply left right :=
  (multiply_eq_manual left right leftBound rightBound).trans (P256InternalMulCorrect.multiply_eq_manual left right leftBound rightBound).symm

theorem canonical_output (left right : Words) (leftBound : bounded left) (rightBound : bounded right)
    (leftCanonical : pack left < P256MontgomeryFold.prime) (rightCanonical : pack right < P256MontgomeryFold.prime) :
    pack (multiply left right) < P256MontgomeryFold.prime := by
  rw [multiply_eq_manual left right leftBound rightBound]
  exact P256MontgomeryProduct.multiply_canonical left right leftBound rightBound leftCanonical rightCanonical

theorem raw_residue (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    radix ^ 4 * pack (multiply left right) ≡ pack left * pack right [MOD P256MontgomeryFold.prime] := by
  rw [multiply_eq_manual left right leftBound rightBound]
  exact P256MontgomeryProduct.multiply_modEq left right leftBound rightBound

theorem raw_canonical_iff (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    pack (multiply left right) < P256MontgomeryFold.prime ↔
      WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 (pack left * pack right) < 2 * P256MontgomeryFold.prime := by
  rw [multiply_eq_manual left right leftBound rightBound]
  exact P256MontgomeryProduct.multiply_canonical_iff left right leftBound rightBound

set_option maxRecDepth 4096 in
theorem operands_checked : WordRegisterBounds.codeCheck radix P256PublicMulProgram.program = true := by rfl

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

theorem every_prefix (state : State) (within : WordRegisterBounds.Bounded radix state) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256PublicMulProgram.program.take count) state) :=
  WordRegisterBounds.prefix_bound radix state P256PublicMulProgram.program count (by decide) within operands_checked

theorem multiply_prefix (left right : Words) (leftBound : bounded left) (rightBound : bounded right) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256PublicMulProgram.program.take count) (initial left right)) :=
  every_prefix (initial left right) (initial_bound left right leftBound rightBound) count

theorem literal_boundary_noncanonical : P256MontgomeryFold.prime ≤
    pack (multiply (unpack P256MontgomeryBoundary.left) (unpack P256MontgomeryBoundary.right)) := by
  rw [multiply_eq_manual (unpack P256MontgomeryBoundary.left) (unpack P256MontgomeryBoundary.right)
    (unpack_bounded _) (unpack_bounded _)]
  exact P256MontgomeryBoundary.manual_boundary_noncanonical

end Cryptopals.P256PublicMulCorrect
