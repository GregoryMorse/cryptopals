import SchoofPsi13ClassicalStep7

/-! The checked recurrence agrees with the independently supplied Psi-13 coefficients. -/
namespace Cryptopals.SchoofPsi13ClassicalDifference

open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofIntBridge

theorem thirteen_difference :
    sourceIntegerDifference field thirteenLeft thirteenRight =
      Cryptopals.SchoofPsi13PublishedData.coefficients := by
  set_option maxRecDepth 8192 in
  decide +kernel

end Cryptopals.SchoofPsi13ClassicalDifference
