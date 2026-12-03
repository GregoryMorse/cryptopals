import GeneratedRSA61CrtReady
import TwoRecordCrt61

set_option autoImplicit false
set_option Elab.async false

/-! The two computed local logs are merged by the manual
source generalized-CRT constructor into one canonical exponent. -/
namespace Cryptopals.GeneratedRSA61CrossCrt

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61CrtReady
open SubgroupCrt57
open ConcreteDuplicateRSA61Inputs (signature message)

theorem selected_cross_crt_returns :
    ∃ (pairP pairQ : Nat × Nat)
      (leftBase leftTarget : (ZMod (candidate baseP pairP))ˣ)
      (rightBase rightTarget : (ZMod (candidate baseQ pairQ))ˣ)
      (leftExponent : Fin (candidate baseP pairP - 1))
      (rightExponent : Fin (candidate baseQ pairQ - 1))
      (output : Int),
      firstP = some pairP ∧ firstQ = some pairQ ∧
      (leftBase : ZMod (candidate baseP pairP)) = signature ∧
      (leftTarget : ZMod (candidate baseP pairP)) = message ∧
      (rightBase : ZMod (candidate baseQ pairQ)) = signature ∧
      (rightTarget : ZMod (candidate baseQ pairQ)) = message ∧
      orderOf leftBase = candidate baseP pairP - 1 ∧
      orderOf rightBase = candidate baseQ pairQ - 1 ∧
      orderOf leftTarget = candidate baseP pairP - 1 ∧
      orderOf rightTarget = candidate baseQ pairQ - 1 ∧
      leftTarget = leftBase ^ leftExponent.val ∧
      rightTarget = rightBase ^ rightExponent.val ∧
      FactoredPowerReconstruction.solve leftBase leftTarget
        (candidate baseP pairP - 1) (factorList baseP pairP) =
          some leftExponent.val ∧
      FactoredPowerReconstruction.solve rightBase rightTarget
        (candidate baseQ pairQ - 1) (factorList baseQ pairQ) =
          some rightExponent.val ∧
      run [((leftExponent.val : Int), candidate baseP pairP - 1),
        ((rightExponent.val : Int), candidate baseQ pairQ - 1)] =
          some (output, Nat.lcm (candidate baseP pairP - 1)
            (candidate baseQ pairQ - 1)) ∧
      Canonical (output, Nat.lcm (candidate baseP pairP - 1)
        (candidate baseQ pairQ - 1)) ∧
      output ≡ (leftExponent.val : Int)
        [ZMOD ((candidate baseP pairP - 1 : Nat) : Int)] ∧
      output ≡ (rightExponent.val : Int)
        [ZMOD ((candidate baseQ pairQ - 1 : Nat) : Int)] ∧
      (FactoredPowerReconstruction.collect leftBase leftTarget
        (candidate baseP pairP - 1) (factorList baseP pairP)).2 ≤
        FactoredPowerReconstruction.workBound (factorList baseP pairP) ∧
      (FactoredPowerReconstruction.collect rightBase rightTarget
        (candidate baseQ pairQ - 1) (factorList baseQ pairQ)).2 ≤
        FactoredPowerReconstruction.workBound (factorList baseQ pairQ) := by
  obtain ⟨pairP, pairQ, leftBase, leftTarget, rightBase, rightTarget,
    leftExponent, rightExponent, foundP, foundQ,
    leftBaseValue, leftTargetValue, rightBaseValue, rightTargetValue,
    leftOrder, rightOrder, leftTargetOrder, rightTargetOrder,
    leftPower, rightPower,
    leftSolved, rightSolved, compatible, leftWork, rightWork⟩ :=
      selected_local_solvers_crt_ready
  have pPrime := admitted_prime baseP pairP 5 (firstP_sound pairP foundP)
  have qPrime := admitted_prime baseQ pairQ 2 (firstQ_sound pairQ foundQ)
  obtain ⟨output, returned, canonical, leftCongruence, rightCongruence⟩ :=
    TwoRecordCrt61.run_succeeds
      leftExponent.val rightExponent.val
      (candidate baseP pairP - 1) (candidate baseQ pairQ - 1)
      (Nat.sub_pos_of_lt pPrime.one_lt)
      (Nat.sub_pos_of_lt qPrime.one_lt)
      leftExponent.isLt compatible
  exact ⟨pairP, pairQ, leftBase, leftTarget, rightBase, rightTarget,
    leftExponent, rightExponent, output, foundP, foundQ,
    leftBaseValue, leftTargetValue, rightBaseValue, rightTargetValue,
    leftOrder, rightOrder, leftTargetOrder, rightTargetOrder,
    leftPower, rightPower,
    leftSolved, rightSolved, returned, canonical,
    leftCongruence, rightCongruence, leftWork, rightWork⟩

end Cryptopals.GeneratedRSA61CrossCrt
