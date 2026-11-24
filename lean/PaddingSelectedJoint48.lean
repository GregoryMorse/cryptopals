import PaddingSelectedFiber48
import PaddingJointSource48

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.PaddingSelectedJoint48
open Cryptopals.PaddingBlindingSelect48 Cryptopals.PaddingJointSource48
open Cryptopals.PaddingSelectedFiber48
open Cryptopals.PaddingUnitPermutation48

/-- An independent uniform raw factor source and controller source have a
    whole failure count at most 2^-128 when the controller is selected by the
    first accepted factor. Both no-result branches are included. -/
theorem selected_joint_bad_count_128 (message blocks p q space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
    (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q))
    (inverse : Fin (p * q) → Int)
    (inverseLaw : ∀ target, UnitPrefix (4 * blocks) (p * q) target →
      ((target.val : Int) * inverse target) % ((p * q : Nat) : Int) = 1)
    (oracle : Fin (p * q) → Int → Bool)
    (honest : ∀ target, UnitPrefix (4 * blocks) (p * q) target →
      ∀ multiplier, oracle target multiplier = true ↔
        PaddingIntervals.PrefixAccepted ((target.val : Int) * multiplier)
          ((p * q : Nat) : Int) ((4 * blocks : Nat) : Int)) :
    (badPairs
      (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
      (selectedControllerBad message blocks (p * q) space fuel
        (129 * 262144) oracle)).card * 2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q) *
          Cryptopals.PaddingSecurityBudget47.samplerAttemptsFor 130
            (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q))) := by
  classical
  have firstBound :
      (badBlindingWords message (4 * blocks) (p * q) (129 * 262144)).card *
        2 ^ 129 ≤ Fintype.card (FactorWords (p * q) (129 * 262144)) := by
    simpa only [FactorWords, Fintype.card_fun, Fintype.card_fin] using
      selected_blinding_bad_count_129 message blocks p q primeP primeQ distinct
        unitMessage (by omega) byteWidth
  have secondBound (words : FactorWords (p * q) (129 * 262144))
      (good : words ∉
        badBlindingWords message (4 * blocks) (p * q) (129 * 262144)) :
      (selectedControllerBad message blocks (p * q) space fuel (129 * 262144)
        oracle words).card * 2 ^ 129 ≤
          Fintype.card (Cryptopals.PaddingSampledResume129.SourceWords129 (p * q) space) :=
    selected_controller_bad_count_129 message blocks (p * q) space fuel
      (129 * 262144) blocksPositive wide byteWidth within half
      inverse inverseLaw oracle honest words good
  have combined := bad_pairs_good_fibers_count_128
    (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
    (selectedControllerBad message blocks (p * q) space fuel (129 * 262144) oracle)
    firstBound secondBound
  simpa only [FactorWords, Cryptopals.PaddingSampledResume129.SourceWords129,
    Fintype.card_fun, Fintype.card_fin] using combined

end Cryptopals.PaddingSelectedJoint48
