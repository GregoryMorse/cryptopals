import P256ScalarGroupLoop
import P256ScalarTableLookup
import P256ScalarInfinityLoop
import P256ScalarComplete

set_option autoImplicit false

/-! Complete raw/word/API group composition on the reached computable
domain. Zero scalar and every bounded infinity input bypass all local
field gates. No successful output is supplied to the checker. -/
namespace Cryptopals.P256ScalarGroupComplete

open P256PointAlgebra (Point)
open P256CarryLimb P256CarryFault P256ScalarGroupPrimitives

def check (input : Point Nat) (scalar : Words) : Bool :=
  if pack scalar = 0 then true else if input.z % prime = 0 then true else
    P256ScalarTableGroup.tableCheck input &&
      P256ScalarGroupLoop.sourceCheck (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.integers input)) scalar

theorem packed_zero_words (scalar : Words) (zero : pack scalar = 0) : scalar = P256ScalarZero.zeroScalar := by
  cases scalar with
  | mk w0 w1 w2 w3 =>
      simp [pack, radix] at zero
      rcases zero with ⟨⟨⟨rfl, rfl⟩, rfl⟩, rfl⟩
      rfl

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

theorem complete_integer_group (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (within : P256TableRaw.IntegerBound input)
    (scalar : Words) (scalarBound : bounded scalar) (checked : check input scalar = true) (represents : Rep b input P) :
    Rep b (P256ScalarRaw.runIntegers input scalar) ((pack scalar : Int) • P) := by
  by_cases scalarZero : pack scalar = 0
  · have wordsZero := packed_zero_words scalar scalarZero
    rw [scalarZero, Int.natCast_zero, zero_zsmul, wordsZero, P256ScalarRaw.runIntegers,
      P256ScalarZero.complete_integer_zero]
    exact infinity_group b P256ScalarSelection.zero (by decide)
  · by_cases zeroZ : input.z % prime = 0
    · have pointZero : P = 0 :=
        (JacobianRepresentedDomain.infinity_iff_zero (-3) b (imported input) P represents).1
          ((decode_zero_iff (F := F) input.z).2 zeroZ)
      rw [pointZero, smul_zero]
      exact infinity_group b _ (P256ScalarInfinityLoop.complete_infinity (F := F) input within zeroZ scalar)
    · simp only [check, scalarZero, zeroZ, ↓reduceIte, Bool.and_eq_true] at checked
      exact P256ScalarGroupLoop.complete_group b _ (P256ScalarTableLookup.table_bounds input within) P
        (P256ScalarTableLookup.selection_group b _ P
          (P256ScalarTableGroup.complete_group_table b input P within checked.1 represents)) scalar scalarBound checked.2

theorem complete_word_group (b : F) (input : Point Words)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (within : P256TableRaw.WordBound input)
    (scalar : Words) (scalarBound : bounded scalar)
    (checked : check (P256RawPointOps.packed input) scalar = true)
    (represents : Rep b (P256RawPointOps.packed input) P) :
    ∃ output, P256ScalarRaw.runWords input scalar = some output ∧ P256TableRaw.WordBound output ∧
      Rep b (P256RawPointOps.packed output) ((pack scalar : Int) • P) := by
  obtain ⟨output, done, bounds, exactRaw⟩ := P256ScalarRaw.complete_source_return input scalar within
  refine ⟨output, done, bounds, ?_⟩
  rw [exactRaw]
  exact complete_integer_group b _ P (P256ScalarComplete.packed_bound input within) scalar scalarBound checked represents

theorem complete_api_group (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat)
    (valid : P256ScalarComplete.Valid input scalar) (checked : check input (unpack scalar) = true)
    (represents : Rep b input P) :
    ∃ output, P256ScalarComplete.run input scalar = some output ∧ P256TableRaw.IntegerBound output ∧
      Rep b output ((scalar : Int) • P) := by
  obtain ⟨output, done, bounds, exactRaw, exactScalar⟩ := P256ScalarComplete.accepted_result input scalar valid
  refine ⟨output, done, bounds, ?_⟩
  rw [exactRaw]
  have result := complete_integer_group b input P valid.1 (unpack scalar) (unpack_bounded scalar) checked represents
  simpa only [exactScalar] using result

end Cryptopals.P256ScalarGroupComplete
