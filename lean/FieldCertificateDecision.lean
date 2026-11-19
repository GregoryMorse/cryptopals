import PrattConstruct
import Mathlib.Data.Nat.Factors

set_option autoImplicit false
set_option Elab.async false

/-! Optional proof-carrying primality with an exact manual fallback.
Factor tests and reserved certificate power checks are separate counts. -/
namespace Cryptopals.FieldCertificateDecision

open PrattTree (Certificate)

theorem factor_singleton_iff (n : Nat) (positive : 0 < n) :
    (PrattConstruct.completeFactors n).factors = [n] ↔ n.Prime := by
  have spec := PrattConstruct.complete_factors_spec n positive
  constructor
  · intro single
    exact spec.prime n (single.symm ▸ List.mem_singleton_self n)
  · intro prime
    have factors := Nat.primeFactorsList_unique spec.product spec.prime
    rw [Nat.primeFactorsList_prime prime] at factors
    exact List.perm_singleton.mp factors

private def checkCertificate (n : Nat) : Option Certificate → Bool × Nat
  | none => (false, 0)
  | some tree =>
      if PrattTree.value tree = n ∧ PrattTree.nodeCount tree ≤ PrattTree.nodeBudget n then
        (PrattTree.validate tree, PrattTree.powerChecks tree)
      else (false, 0)

private theorem certificate_sound (n : Nat) (certificate : Option Certificate)
    (accepted : (checkCertificate n certificate).1 = true) : n.Prime := by
  cases certificate with
  | none => simp [checkCertificate] at accepted
  | some tree =>
      by_cases admitted : PrattTree.value tree = n ∧ PrattTree.nodeCount tree ≤ PrattTree.nodeBudget n
      · simp only [checkCertificate, admitted] at accepted
        exact admitted.1 ▸ PrattTree.validate_sound tree accepted
      · simp only [checkCertificate, admitted, ite_false, Bool.false_eq_true] at accepted

private theorem certificate_budget (n : Nat) (certificate : Option Certificate) :
    (checkCertificate n certificate).2 ≤ 2 * PrattTree.nodeBudget n := by
  cases certificate with
  | none => exact Nat.zero_le _
  | some tree =>
      by_cases admitted : PrattTree.value tree = n ∧ PrattTree.nodeCount tree ≤ PrattTree.nodeBudget n
      · simp only [checkCertificate, admitted]
        change PrattTree.powerChecks tree ≤ _
        have counted := PrattTree.power_checks_eq tree
        have bounded := Nat.mul_le_mul_left 2 admitted.2
        omega
      · simp only [checkCertificate, admitted, ite_false, Nat.zero_le]

structure Report where
  verdict : Bool
  factorTests : Nat
  certificatePowerBudget : Nat

def compute (n : Nat) (certificate : Option Certificate) : Report :=
  if n < 2 then ⟨false, 0, 0⟩
  else
    let checked := checkCertificate n certificate
    if checked.1 then ⟨true, 0, checked.2⟩
    else
      let factors := PrattConstruct.completeFactors n
      ⟨factors.factors == [n], factors.tested, checked.2⟩

theorem verdict_iff (n : Nat) (certificate : Option Certificate) :
    (compute n certificate).verdict = true ↔ n.Prime := by
  by_cases small : n < 2
  · have composite : ¬ n.Prime := fun prime => (Nat.not_le_of_gt small) prime.two_le
    simp [compute, small, composite]
  · by_cases accepted : (checkCertificate n certificate).1 = true
    · simp [compute, small, accepted, certificate_sound n certificate accepted]
    · simpa only [compute, small, accepted, Bool.false_eq_true, ite_false, beq_iff_eq] using
        factor_singleton_iff n (by omega)

theorem exact_verdict (n : Nat) (certificate : Option Certificate) :
    (compute n certificate).verdict = decide n.Prime := by
  by_cases prime : n.Prime
  · have found := (verdict_iff n certificate).mpr prime
    simp [prime, found]
  · have rejected := Bool.eq_false_iff.mpr (fun found => prime ((verdict_iff n certificate).mp found))
    simp [prime, rejected]

theorem complete_budget (n : Nat) (certificate : Option Certificate) :
    (compute n certificate).factorTests ≤ n ∧
      (compute n certificate).certificatePowerBudget ≤ 2 * PrattTree.nodeBudget n := by
  have powers := certificate_budget n certificate
  unfold compute
  split
  · exact ⟨Nat.zero_le _, Nat.zero_le _⟩
  · rename_i large
    dsimp only
    split
    · exact ⟨Nat.zero_le _, powers⟩
    · exact ⟨(PrattConstruct.complete_factors_spec n (by omega)).tested_le, powers⟩

theorem valid_certificate_fast_path (n : Nat) (tree : Certificate)
    (label : PrattTree.value tree = n) (valid : PrattTree.validate tree = true) :
    (compute n (some tree)).verdict = true ∧
      (compute n (some tree)).factorTests = 0 ∧
      (compute n (some tree)).certificatePowerBudget = PrattTree.powerChecks tree := by
  have prime : n.Prime := label ▸ PrattTree.validate_sound tree valid
  have within := PrattTree.node_count_bound tree valid
  rw [label] at within
  simp [compute, checkCertificate, label, valid, within, Nat.not_lt.mpr prime.two_le]

theorem generated_certificate_fast_path (n : Nat) (prime : n.Prime) :
    ∃ tree, (PrattConstruct.generate n).certificate = some tree ∧
      (compute n (some tree)).verdict = true ∧
      (compute n (some tree)).factorTests = 0 ∧
      (compute n (some tree)).certificatePowerBudget = PrattTree.powerChecks tree := by
  have spec := PrattConstruct.generate_spec n
  cases generated : (PrattConstruct.generate n).certificate with
  | none =>
      simp only [PrattConstruct.Specification, generated] at spec
      exact (spec.1 prime).elim
  | some tree =>
      simp only [PrattConstruct.Specification, generated] at spec
      exact ⟨tree, rfl, valid_certificate_fast_path n tree spec.label spec.valid⟩

end Cryptopals.FieldCertificateDecision
