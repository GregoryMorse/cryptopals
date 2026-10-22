import Solution4_31

/-! The concrete virtual timing service's paired candidate/control prefix
signal. The control toggles bit seven, exactly as in the Python/C# loops. -/
namespace Cryptopals.NoisyTimingBudget

open Cryptopals.FixedXor Cryptopals.HMACTiming

def sourceControl (candidate : Byte) : Byte :=
  candidate ^^^ (128 : Byte)

theorem source_control_ne (candidate : Byte) :
    sourceControl candidate ≠ candidate := by
  intro equal
  have zero : (128 : Byte) = 0 :=
    (BitVec.xor_right_inj candidate).mp (by
      simpa [sourceControl] using equal)
  have nonzero : (128 : Byte) ≠ 0 := by decide
  exact nonzero zero

def sourceProbeSuffix (known : List Byte) : List Byte :=
  List.replicate (20 - known.length - 1) 0

theorem source_probe_length (known : List Byte) (candidate : Byte)
    (prefixShort : known.length < 20) :
    (known ++ candidate :: sourceProbeSuffix known).length = 20 := by
  simp only [List.length_append, List.length_cons,
    sourceProbeSuffix, List.length_replicate]
  omega

theorem source_probe_suffix_length (known suffix : List Byte)
    (correct : Byte)
    (tagLength : (known ++ correct :: suffix).length = 20) :
    (sourceProbeSuffix known).length = suffix.length := by
  simp only [List.length_append, List.length_cons] at tagLength
  simp only [sourceProbeSuffix, List.length_replicate]
  omega

def sourceIdealPair (expected known : List Byte) (candidate : Byte) : Int :=
  ((5000 * prefixLength expected
    (known ++ candidate :: sourceProbeSuffix known) : Nat) : Int) -
  ((5000 * prefixLength expected
    (known ++ sourceControl candidate :: sourceProbeSuffix known) : Nat) : Int)

theorem source_ideal_pair_signal (known suffix : List Byte)
    (correct : Byte) :
    (5000 : Int) ≤ sourceIdealPair (known ++ correct :: suffix) known correct ∧
      ∀ candidate, candidate ≠ correct →
        sourceIdealPair (known ++ correct :: suffix) known candidate ≤ 0 := by
  constructor
  · have different := source_control_ne correct
    simp only [sourceIdealPair, common_prefix_delay]
    simp only [prefixLength, ite_eq_right (Ne.symm different), ite_true,
      Nat.add_zero]
    omega
  · intro candidate different
    simp only [sourceIdealPair, common_prefix_delay]
    simp only [prefixLength, ite_eq_right (Ne.symm different)]
    by_cases controlCorrect : correct = sourceControl candidate
    · simp only [ite_eq_left controlCorrect]
      omega
    · simp only [ite_eq_right controlCorrect]
      omega

end Cryptopals.NoisyTimingBudget
