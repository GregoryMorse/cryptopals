import GeneratedRSA61SelectedReconstruction
import GeneratedRSA61OddLogs
import OddCrtCompatibility61

set_option autoImplicit false
set_option Elab.async false

/-! The two actually selected local solver outputs satisfy the
cross-prime generalized-CRT compatibility condition. -/
namespace Cryptopals.GeneratedRSA61CrtReady

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61FactorCover
open GeneratedRSA61SelectedReconstruction
open GeneratedRSA61OddLogs
open ConcreteDuplicateRSA61Inputs (signature message)

theorem admitted_reconstruction_odd (baseFactors : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat)
    (accepted : admitted baseFactors pair lucasWitness = true)
    (nodup : (factorList baseFactors pair).Nodup) :
    ∃ (base target : (ZMod (candidate baseFactors pair))ˣ)
      (exponent : Fin (candidate baseFactors pair - 1)),
      (base : ZMod (candidate baseFactors pair)) = signature ∧
      (target : ZMod (candidate baseFactors pair)) = message ∧
      orderOf base = candidate baseFactors pair - 1 ∧
      orderOf target = candidate baseFactors pair - 1 ∧
      target = base ^ exponent.val ∧
      FactoredPowerReconstruction.solve base target
        (candidate baseFactors pair - 1) (factorList baseFactors pair) =
          some exponent.val ∧
      exponent.val % 2 = 1 ∧
      (FactoredPowerReconstruction.collect base target
        (candidate baseFactors pair - 1) (factorList baseFactors pair)).2 ≤
        FactoredPowerReconstruction.workBound (factorList baseFactors pair) := by
  obtain ⟨base, target, exponent, baseValue, targetValue,
      baseOrder, targetOrder, targetPower, odd⟩ :=
    admitted_unit_power_odd baseFactors pair lucasWitness accepted
  have prime := admitted_prime baseFactors pair lucasWitness accepted
  have covered := admitted_factor_cover baseFactors pair lucasWitness accepted nodup
  have result := FactoredPowerReconstruction.full_reconstruction
    base target (candidate baseFactors pair - 1) exponent.val
    (factorList baseFactors pair)
    (Nat.sub_pos_of_lt prime.one_lt) baseOrder
    (by simp [factorList])
    (admitted_factor_valid baseFactors pair lucasWitness accepted)
    covered exponent.isLt targetPower
  exact ⟨base, target, exponent, baseValue, targetValue,
    baseOrder, targetOrder, targetPower, result.1, odd, result.2⟩

theorem selected_local_solvers_crt_ready :
    ∃ (pairP pairQ : Nat × Nat)
      (leftBase leftTarget : (ZMod (candidate baseP pairP))ˣ)
      (rightBase rightTarget : (ZMod (candidate baseQ pairQ))ˣ)
      (leftExponent : Fin (candidate baseP pairP - 1))
      (rightExponent : Fin (candidate baseQ pairQ - 1)),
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
      ((rightExponent.val : Int) - (leftExponent.val : Int)) %
        (Nat.gcd (candidate baseP pairP - 1)
          (candidate baseQ pairQ - 1) : Int) = 0 ∧
      (FactoredPowerReconstruction.collect leftBase leftTarget
        (candidate baseP pairP - 1) (factorList baseP pairP)).2 ≤
        FactoredPowerReconstruction.workBound (factorList baseP pairP) ∧
      (FactoredPowerReconstruction.collect rightBase rightTarget
        (candidate baseQ pairQ - 1) (factorList baseQ pairQ)).2 ≤
        FactoredPowerReconstruction.workBound (factorList baseQ pairQ) := by
  obtain ⟨pairP, foundP⟩ := Option.isSome_iff_exists.mp firstP_isSome
  obtain ⟨pairQ, foundQ⟩ := Option.isSome_iff_exists.mp firstQ_isSome
  obtain ⟨leftBase, leftTarget, leftExponent, leftBaseValue, leftTargetValue, leftOrder, leftTargetOrder, leftPower, leftSolved, leftOdd, leftWork⟩ :=
    admitted_reconstruction_odd baseP pairP 5
      (firstP_sound pairP foundP) (selectedP_nodup pairP foundP)
  obtain ⟨rightBase, rightTarget, rightExponent, rightBaseValue, rightTargetValue, rightOrder, rightTargetOrder, rightPower, rightSolved, rightOdd, rightWork⟩ :=
    admitted_reconstruction_odd baseQ pairQ 2
      (firstQ_sound pairQ foundQ) (selectedQ_nodup pairQ foundQ)
  have compatible := OddCrtCompatibility61.selected_logs_compatible
    pairP pairQ foundP foundQ leftExponent.val rightExponent.val leftOdd rightOdd
  exact ⟨pairP, pairQ, leftBase, leftTarget, rightBase, rightTarget,
    leftExponent, rightExponent, foundP, foundQ,
    leftBaseValue, leftTargetValue, rightBaseValue, rightTargetValue,
    leftOrder, rightOrder, leftTargetOrder, rightTargetOrder,
    leftPower, rightPower,
    leftSolved, rightSolved, compatible, leftWork, rightWork⟩

end Cryptopals.GeneratedRSA61CrtReady
