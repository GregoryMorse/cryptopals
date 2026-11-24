import PaddingSelectedJoint48
import Solution5_39

set_option autoImplicit false

namespace Cryptopals.PaddingSelectedCanonical48
open Cryptopals.PaddingBlindingSelect48 Cryptopals.PaddingJointSource48
open Cryptopals.PaddingSelectedFiber48
open Cryptopals.PaddingSelectedJoint48
open Cryptopals.PaddingUnitPermutation48

noncomputable def idealOracle (bound modulus : Nat)
    (target : Fin modulus) (multiplier : Int) : Bool := by
  classical
  exact decide (PaddingIntervals.PrefixAccepted
    ((target.val : Int) * multiplier) (modulus : Int) (bound : Int))

/-- With the manual Euclidean inverse and the mathematically honest prefix
    predicate, the selected-factor product bound needs no inverse or oracle
    hypothesis. This is still an abstract finite-source model. -/
theorem canonical_selected_bad_count_128 (message blocks p q space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
    (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q)) :
    (badPairs
      (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
      (selectedControllerBad message blocks (p * q) space fuel
        (129 * 262144) (idealOracle (4 * blocks) (p * q)))).card * 2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q) *
          Cryptopals.PaddingSecurityBudget47.samplerAttemptsFor 130
            (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q))) := by
  have modulusLarge : 1 < p * q := by
    exact one_lt_mul'' primeP.one_lt primeQ.one_lt
  have inverseLaw (target : Fin (p * q))
      (accepted : UnitPrefix (4 * blocks) (p * q) target) :
      ((target.val : Int) * Cryptopals.RSA.inverse target.val (p * q)) %
        ((p * q : Nat) : Int) = 1 :=
    Cryptopals.RSA.inverse_correct target.val (p * q) modulusLarge accepted.2.2
  have honest (target : Fin (p * q))
      (_accepted : UnitPrefix (4 * blocks) (p * q) target)
      (multiplier : Int) :
      idealOracle (4 * blocks) (p * q) target multiplier = true ↔
        PaddingIntervals.PrefixAccepted ((target.val : Int) * multiplier)
          ((p * q : Nat) : Int) ((4 * blocks : Nat) : Int) := by
    simp only [idealOracle, decide_eq_true_eq]
  exact selected_joint_bad_count_128 message blocks p q space fuel
    primeP primeQ distinct unitMessage blocksPositive wide byteWidth within half
    (fun target => Cryptopals.RSA.inverse target.val (p * q)) inverseLaw
    (idealOracle (4 * blocks) (p * q)) honest

end Cryptopals.PaddingSelectedCanonical48
