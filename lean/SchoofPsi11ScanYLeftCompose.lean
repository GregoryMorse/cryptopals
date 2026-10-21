import SchoofPsi11ScanYLeft
import SchoofPsi11ScanYLeftCubic

namespace Cryptopals.SchoofPsi11ScanYLeftCompose
open Cryptopals.SchoofPsi11ScanData
open Cryptopals.SchoofPsi11FastPair

theorem checked :
    pairMul targetY candidateZCubed = yLeft := by
  have target_constant : targetY.constant = [] := by decide
  have candidate_constant : candidateZCubed.constant = [] := by decide
  apply Cryptopals.SchoofTorsionRing.Pair.ext
  · change add (mul targetY.constant candidateZCubed.constant)
      (mul (mul targetY.timesY candidateZCubed.timesY) cubic) = yLeft.constant
    rw [target_constant, mul_nil_left]
    change add []
      (Cryptopals.SchoofPsi11FastProof.mulMod
        (Cryptopals.SchoofPsi11FastProof.mulMod
          targetY.timesY candidateZCubed.timesY) cubic) = yLeft.constant
    rw [Cryptopals.SchoofPsi11ScanYLeft.constant_checked,
      Cryptopals.SchoofPsi11ScanYLeftCubic.checked]
    decide
  · change add (mul targetY.constant candidateZCubed.timesY)
      (mul targetY.timesY candidateZCubed.constant) = yLeft.timesY
    rw [target_constant, candidate_constant,
      mul_nil_left, mul_nil_right]
    decide

end Cryptopals.SchoofPsi11ScanYLeftCompose
