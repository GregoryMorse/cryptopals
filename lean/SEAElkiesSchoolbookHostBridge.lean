import SEAElkiesProductFactorCertificate

set_option autoImplicit false

/-! The Python reference convolution skips zero coefficient rows; the C#
reference convolution executes every row. Both are represented by the
source-shaped integer array loops below, followed by the same modular
normalization. This bridges the two host control-flow variants at the
mathematical array level. -/
namespace Cryptopals.SEAElkiesSchoolbookHostBridge

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAElkiesProductFactorCertificate

theorem skipped_and_full_schoolbook_agree (p : Nat)
    (left right : List Int) :
    multiplyIntegerLoopsSkip p left right =
      multiplyIntegerLoops p left right :=
  multiplyIntegerLoopsSkip_eq p left right

theorem skipped_product_guard_iff_factor (p : Nat)
    [Fact (Nat.Prime p)] (initial polynomial : List Int) :
    (∃ quotient : List Int,
      normalizeFieldArray p
        (multiplyIntegerLoopsSkip p quotient (initial ++ [1])) =
          normalizeFieldArray p polynomial) ↔
      fromCoefficients (castCoefficients p (initial ++ [1])) ∣
        fromCoefficients (castCoefficients p polynomial) := by
  simpa only [multiplyIntegerLoopsSkip_eq] using
    exact_product_guard_iff_factor p initial polynomial

end Cryptopals.SEAElkiesSchoolbookHostBridge
