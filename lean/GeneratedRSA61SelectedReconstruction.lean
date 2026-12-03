import GeneratedRSA61FactorCover
import GeneratedRSA61UnitPower
import FactoredPowerReconstruction

set_option autoImplicit false
set_option Elab.async false

/-! Counted reconstruction of selected local logarithms from the
complete generated predecessor factor tables. -/
namespace Cryptopals.GeneratedRSA61SelectedReconstruction

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61UnitPower
open GeneratedRSA61FactorCover
open ConcreteDuplicateRSA61Inputs (signature message)

theorem admitted_factor_valid (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) (accepted : admitted base pair lucasWitness = true) :
    ∀ factor ∈ factorList base pair,
      0 < factor ∧ factor ∣ candidate base pair - 1 := by
  simp only [admitted, Bool.and_eq_true, decide_eq_true_eq] at accepted
  rcases accepted.1 with ⟨⟨⟨⟨⟨⟨_, _⟩, certificate⟩, _⟩, _⟩, _⟩, _⟩
  obtain ⟨_, product, primeTests, _, _⟩ :=
    (PracticalLucasAdmission61.valid_lucas_iff
      (candidate base pair) lucasWitness (factorList base pair)).mp certificate
  intro factor member
  have prime : factor.Prime :=
    (DuplicateRSA61TrialPrime.trial_prime_iff factor).mp
      (primeTests factor member)
  exact ⟨prime.pos, product ▸ List.dvd_prod member⟩

theorem admitted_reconstruction (baseFactors : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat)
    (accepted : admitted baseFactors pair lucasWitness = true)
    (nodup : (factorList baseFactors pair).Nodup) :
    ∃ (base target : (ZMod (candidate baseFactors pair))ˣ)
      (exponent : Fin (candidate baseFactors pair - 1)),
      (base : ZMod (candidate baseFactors pair)) = signature ∧
      (target : ZMod (candidate baseFactors pair)) = message ∧
      FactoredPowerReconstruction.solve base target
        (candidate baseFactors pair - 1) (factorList baseFactors pair) =
          some exponent.val ∧
      (FactoredPowerReconstruction.collect base target
        (candidate baseFactors pair - 1) (factorList baseFactors pair)).2 ≤
        FactoredPowerReconstruction.workBound (factorList baseFactors pair) := by
  obtain ⟨base, target, exponent, baseValue, targetValue, baseOrder, targetPower⟩ :=
    admitted_unit_power baseFactors pair lucasWitness accepted
  have prime := admitted_prime baseFactors pair lucasWitness accepted
  have covered := admitted_factor_cover baseFactors pair lucasWitness accepted nodup
  have result := FactoredPowerReconstruction.full_reconstruction
    base target (candidate baseFactors pair - 1) exponent.val
    (factorList baseFactors pair)
    (Nat.sub_pos_of_lt prime.one_lt) baseOrder
    (by simp [factorList])
    (admitted_factor_valid baseFactors pair lucasWitness accepted)
    covered exponent.isLt targetPower
  exact ⟨base, target, exponent, baseValue, targetValue, result.1, result.2⟩

theorem selectedP_reconstructs (pair : Nat × Nat) (found : firstP = some pair) :
    ∃ (base target : (ZMod (candidate baseP pair))ˣ)
      (exponent : Fin (candidate baseP pair - 1)),
      (base : ZMod (candidate baseP pair)) = signature ∧
      (target : ZMod (candidate baseP pair)) = message ∧
      FactoredPowerReconstruction.solve base target
        (candidate baseP pair - 1) (factorList baseP pair) = some exponent.val ∧
      (FactoredPowerReconstruction.collect base target
        (candidate baseP pair - 1) (factorList baseP pair)).2 ≤
        FactoredPowerReconstruction.workBound (factorList baseP pair) :=
  admitted_reconstruction baseP pair 5 (firstP_sound pair found)
    (selectedP_nodup pair found)

theorem selectedQ_reconstructs (pair : Nat × Nat) (found : firstQ = some pair) :
    ∃ (base target : (ZMod (candidate baseQ pair))ˣ)
      (exponent : Fin (candidate baseQ pair - 1)),
      (base : ZMod (candidate baseQ pair)) = signature ∧
      (target : ZMod (candidate baseQ pair)) = message ∧
      FactoredPowerReconstruction.solve base target
        (candidate baseQ pair - 1) (factorList baseQ pair) = some exponent.val ∧
      (FactoredPowerReconstruction.collect base target
        (candidate baseQ pair - 1) (factorList baseQ pair)).2 ≤
        FactoredPowerReconstruction.workBound (factorList baseQ pair) :=
  admitted_reconstruction baseQ pair 2 (firstQ_sound pair found)
    (selectedQ_nodup pair found)

end Cryptopals.GeneratedRSA61SelectedReconstruction
