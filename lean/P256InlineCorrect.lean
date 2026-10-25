import P256InlineLimb
import P256RawAddition
import P256InternalMulCorrect

set_option autoImplicit false

/-! Complete inline macro interfaces for later point composition. The raw
sum wrap and exact residue criterion are retained, rather than adding a
canonical invariant which is false on some reached raw inputs. -/
namespace Cryptopals.P256InlineCorrect

open WordRegisterMachine WordRegisterViews P256CarryLimb
open P256CarryFault (prime limbModulus)

theorem source_add_contract (state : State) (leftBound : bounded (words4 state 6 7 8 9)) (rightBound : bounded (words4 state 10 11 12 13)) :
    let output := words4 (run radix P256InlinePrograms.addProgram state) 10 11 12 13
    bounded output ∧ pack output = P256RawAddition.addValue (pack (words4 state 6 7 8 9)) (pack (words4 state 10 11 12 13)) := by
  have source := P256InlineLimb.add_exact state leftBound rightBound
  have law := P256RawAddition.finish_raw (words4 state 6 7 8 9) (words4 state 10 11 12 13) leftBound rightBound
  exact ⟨(congrArg bounded source).mpr law.1, (congrArg pack source).trans law.2⟩

theorem source_double_contract (state : State) (within : bounded (words4 state 6 7 8 9)) :
    let output := words4 (run radix P256InlinePrograms.doubleProgram state) 10 11 12 13
    bounded output ∧ pack output = P256InlineDouble.inlineDouble (pack (words4 state 6 7 8 9)) := by
  have source := P256InlineLimb.double_exact state within
  have law := P256RawAddition.finish_raw (words4 state 6 7 8 9) (words4 state 6 7 8 9) within within
  exact ⟨(congrArg bounded source).mpr law.1, (congrArg pack source).trans (law.2.trans (P256RawAddition.double_eq _))⟩

def add (left right : Words) : Words :=
  words4 (run radix P256InlinePrograms.addProgram (P256InternalMulCorrect.initial left right)) 10 11 12 13
def double (input : Words) : Words :=
  words4 (run radix P256InlinePrograms.doubleProgram (P256InternalMulCorrect.initial input input)) 10 11 12 13

theorem input_views (left right : Words) :
    words4 (P256InternalMulCorrect.initial left right) 6 7 8 9 = left ∧
      words4 (P256InternalMulCorrect.initial left right) 10 11 12 13 = right := ⟨rfl, rfl⟩

theorem add_eq_manual (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    add left right = P256MontgomeryFinish.finish left right :=
  P256InlineLimb.add_exact (P256InternalMulCorrect.initial left right) leftBound rightBound

theorem double_eq_manual (input : Words) (within : bounded input) : double input = P256MontgomeryFinish.finish input input :=
  P256InlineLimb.double_exact (P256InternalMulCorrect.initial input input) within

theorem add_contract (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    bounded (add left right) ∧ pack (add left right) = P256RawAddition.addValue (pack left) (pack right) :=
  source_add_contract (P256InternalMulCorrect.initial left right) leftBound rightBound

theorem double_contract (input : Words) (within : bounded input) :
    bounded (double input) ∧ pack (double input) = P256InlineDouble.inlineDouble (pack input) :=
  source_double_contract (P256InternalMulCorrect.initial input input) within

theorem double_eq_add (input : Words) (within : bounded input) : double input = add input input :=
  (double_eq_manual input within).trans (add_eq_manual input input within within).symm

theorem pack_bounded (input : Words) (within : bounded input) : pack input < limbModulus := by
  rw [← P256RawAddition.limb_modulus]
  exact pack_lt_radix_four input within

theorem add_canonical (left right : Words) (leftBound : bounded left) (rightBound : bounded right)
    (leftCanonical : pack left < prime) (rightCanonical : pack right < prime) :
    pack (add left right) = (pack left + pack right) % prime := by
  rw [(add_contract left right leftBound rightBound).2]
  exact P256RawAddition.canonical_inputs _ _ leftCanonical rightCanonical

theorem double_canonical (input : Words) (within : bounded input) (canonical : pack input < prime) :
    pack (double input) = (2 * pack input) % prime := by
  rw [(double_contract input within).2]
  exact P256InlineDouble.inlineDouble_canonical (pack input) canonical

theorem add_residue_iff (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    pack (add left right) % prime = (pack left + pack right) % prime ↔ pack left + pack right < limbModulus + prime := by
  rw [(add_contract left right leftBound rightBound).2]
  exact P256RawAddition.residue_iff _ _ (pack_bounded left leftBound) (pack_bounded right rightBound)

theorem add_wrapped_result (left right : Words) (leftBound : bounded left) (rightBound : bounded right)
    (wrapped : limbModulus + prime ≤ pack left + pack right) :
    pack (add left right) < prime ∧ pack (add left right) % prime ≠ (pack left + pack right) % prime := by
  rw [(add_contract left right leftBound rightBound).2]
  have lb := pack_bounded left leftBound
  have rb := pack_bounded right rightBound
  exact P256RawAddition.wrapped_wrong_residue _ _ (by omega) wrapped

theorem add_operands_checked : WordRegisterBounds.codeCheck radix P256InlinePrograms.addProgram = true := by rfl
theorem double_operands_checked : WordRegisterBounds.codeCheck radix P256InlinePrograms.doubleProgram = true := by rfl

theorem add_every_prefix (state : State) (within : WordRegisterBounds.Bounded radix state) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256InlinePrograms.addProgram.take count) state) :=
  WordRegisterBounds.prefix_bound radix state P256InlinePrograms.addProgram count (by decide) within add_operands_checked

theorem double_every_prefix (state : State) (within : WordRegisterBounds.Bounded radix state) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256InlinePrograms.doubleProgram.take count) state) :=
  WordRegisterBounds.prefix_bound radix state P256InlinePrograms.doubleProgram count (by decide) within double_operands_checked

theorem add_prefix (left right : Words) (leftBound : bounded left) (rightBound : bounded right) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256InlinePrograms.addProgram.take count) (P256InternalMulCorrect.initial left right)) :=
  add_every_prefix _ (P256InternalMulCorrect.initial_bound left right leftBound rightBound) count

theorem double_prefix (input : Words) (within : bounded input) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256InlinePrograms.doubleProgram.take count) (P256InternalMulCorrect.initial input input)) :=
  double_every_prefix _ (P256InternalMulCorrect.initial_bound input input within within) count

end Cryptopals.P256InlineCorrect
