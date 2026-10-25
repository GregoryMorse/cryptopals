import P256SquareSource
import WordRegisterBounds

set_option autoImplicit false

/-! Input/output contracts for both optimized square routines. The raw
one-subtraction behavior and its exact canonicality threshold are retained;
every instruction prefix has bounded words and a one-bit carry/borrow. -/
namespace Cryptopals.P256SquareCorrect

open WordRegisterMachine WordRegisterViews P256CarryLimb

def initial (start : Nat) (input : Words) : State :=
  { registers := fun index =>
      if index = start then input.w0 else if index = start + 1 then input.w1 else
      if index = start + 2 then input.w2 else if index = start + 3 then input.w3 else 0,
    carry := 0 }

def internalSquare (input : Words) : Words :=
  words4 (run radix P256InternalSquareProgram.program (initial 6 input)) 6 7 8 9

def publicSquare (input : Words) : Words :=
  words4 (run radix P256PublicSquareProgram.program (initial 15 input)) 19 20 21 22

theorem internal_input (input : Words) : words4 (initial 6 input) 6 7 8 9 = input := rfl
theorem public_input (input : Words) : words4 (initial 15 input) 15 16 17 18 = input := rfl

theorem internal_contract (input : Words) (within : bounded input) :
    bounded (internalSquare input) ∧ pack (internalSquare input) = P256SquareSource.value input :=
  P256SquareSource.internal_contract (initial 6 input) within

theorem public_contract (input : Words) (within : bounded input) :
    bounded (publicSquare input) ∧ pack (publicSquare input) = P256SquareSource.value input :=
  P256SquareSource.public_contract (initial 15 input) within

theorem manual_value (input : Words) (within : bounded input) :
    bounded (P256MontgomeryProduct.multiply input input) ∧
      pack (P256MontgomeryProduct.multiply input input) = P256SquareSource.value input := by
  simpa only [P256SquareSource.value, Nat.pow_two] using
    P256MontgomeryProduct.multiply_contract input input within within

theorem internal_eq_manual (input : Words) (within : bounded input) :
    internalSquare input = P256MontgomeryProduct.multiply input input := by
  have source := internal_contract input within
  have manual := manual_value input within
  exact LimbSourceLayout.pack_injective (internalSquare input) (P256MontgomeryProduct.multiply input input)
    source.1 manual.1 (source.2.trans manual.2.symm)

theorem public_eq_manual (input : Words) (within : bounded input) :
    publicSquare input = P256MontgomeryProduct.multiply input input := by
  have source := public_contract input within
  have manual := manual_value input within
  exact LimbSourceLayout.pack_injective (publicSquare input) (P256MontgomeryProduct.multiply input input)
    source.1 manual.1 (source.2.trans manual.2.symm)

theorem routes_agree (input : Words) (within : bounded input) : internalSquare input = publicSquare input :=
  (internal_eq_manual input within).trans (public_eq_manual input within).symm

theorem internal_canonical (input : Words) (within : bounded input) (canonical : pack input < P256MontgomeryFold.prime) :
    pack (internalSquare input) < P256MontgomeryFold.prime := by
  rw [internal_eq_manual input within]
  exact P256MontgomeryProduct.multiply_canonical input input within within canonical canonical

theorem public_canonical (input : Words) (within : bounded input) (canonical : pack input < P256MontgomeryFold.prime) :
    pack (publicSquare input) < P256MontgomeryFold.prime := by
  rw [public_eq_manual input within]
  exact P256MontgomeryProduct.multiply_canonical input input within within canonical canonical

theorem internal_raw_residue (input : Words) (within : bounded input) :
    radix ^ 4 * pack (internalSquare input) ≡ pack input ^ 2 [MOD P256MontgomeryFold.prime] := by
  rw [internal_eq_manual input within, Nat.pow_two]
  exact P256MontgomeryProduct.multiply_modEq input input within within

theorem public_raw_residue (input : Words) (within : bounded input) :
    radix ^ 4 * pack (publicSquare input) ≡ pack input ^ 2 [MOD P256MontgomeryFold.prime] := by
  rw [public_eq_manual input within, Nat.pow_two]
  exact P256MontgomeryProduct.multiply_modEq input input within within

theorem internal_raw_canonical_iff (input : Words) (within : bounded input) :
    pack (internalSquare input) < P256MontgomeryFold.prime ↔
      WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 (pack input ^ 2) < 2 * P256MontgomeryFold.prime := by
  rw [internal_eq_manual input within, Nat.pow_two]
  exact P256MontgomeryProduct.multiply_canonical_iff input input within within

theorem public_raw_canonical_iff (input : Words) (within : bounded input) :
    pack (publicSquare input) < P256MontgomeryFold.prime ↔
      WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 (pack input ^ 2) < 2 * P256MontgomeryFold.prime := by
  rw [public_eq_manual input within, Nat.pow_two]
  exact P256MontgomeryProduct.multiply_canonical_iff input input within within

set_option maxRecDepth 4096 in
theorem internal_operands_checked : WordRegisterBounds.codeCheck radix P256InternalSquareProgram.program = true := by rfl

set_option maxRecDepth 4096 in
theorem public_operands_checked : WordRegisterBounds.codeCheck radix P256PublicSquareProgram.program = true := by rfl

theorem initial_bound (start : Nat) (input : Words) (within : bounded input) :
    WordRegisterBounds.Bounded radix (initial start input) := by
  refine ⟨?_, by change (0 : Nat) ≤ 1; decide⟩
  intro index
  dsimp only [initial]
  split_ifs <;> first
    | exact within.1
    | exact within.2.1
    | exact within.2.2.1
    | exact within.2.2.2
    | exact (by decide : 0 < radix)

theorem internal_every_prefix (state : State) (within : WordRegisterBounds.Bounded radix state) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256InternalSquareProgram.program.take count) state) :=
  WordRegisterBounds.prefix_bound radix state P256InternalSquareProgram.program count (by decide) within internal_operands_checked

theorem public_every_prefix (state : State) (within : WordRegisterBounds.Bounded radix state) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256PublicSquareProgram.program.take count) state) :=
  WordRegisterBounds.prefix_bound radix state P256PublicSquareProgram.program count (by decide) within public_operands_checked

theorem internal_square_prefix (input : Words) (within : bounded input) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256InternalSquareProgram.program.take count) (initial 6 input)) :=
  internal_every_prefix (initial 6 input) (initial_bound 6 input within) count

theorem public_square_prefix (input : Words) (within : bounded input) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256PublicSquareProgram.program.take count) (initial 15 input)) :=
  public_every_prefix (initial 15 input) (initial_bound 15 input within) count

end Cryptopals.P256SquareCorrect
