import ConcreteChallenge60FiniteSearch

set_option autoImplicit false

/-! Source-shaped acceptance predicate for the exact-order x-coordinate
scan. The host's modular field, curve test, and fixed-width ladder still
require their own source-language refinement. -/
namespace Cryptopals.ConcreteChallenge60HostPredicate

open ConcreteCurve MontgomeryLadder
open ConcreteChallenge60TwistSearch
open ConcreteChallenge60TwistCombinedExact
open TwistFiniteCoordinateSearch

private abbrev field : Nat := 233970423115425145524320034830162017933
private abbrev twistOrder : Nat := 233970423115425145549737651362517029924
private abbrev attackOrder : Nat := 37220200115549684379403037

noncomputable def accepted (order : Nat) (factors : List Nat) (input : Nat) : Bool := by
  classical
  let u : F := input
  let projected := hostLadderX (534 : F) u (twistOrder / order) 128
  exact decide (u ≠ 0 ∧ (¬ ∃ y : F, y ^ 2 = rhs 534 u) ∧
    projected ≠ 0 ∧ hostLadderX (534 : F) projected order 128 = 0 ∧
    ∀ q ∈ factors, hostLadderX (534 : F) projected (order / q) 128 ≠ 0)

theorem prime_probe_accepts (order : Nat) (positive : 0 < order)
    (input projected : Nat)
    (probe : PrimeProbe (input : F) (projected : F) order) :
    accepted order [order] input = true := by
  rcases probe with ⟨offCurve, inputNonzero, projectedNonzero,
    projection, period, nontrivial⟩
  have quotient : order / order = 1 := Nat.div_self (by omega)
  simp only [accepted, decide_eq_true_eq]
  rw [projection]
  refine ⟨inputNonzero, offCurve, projectedNonzero, period, ?_⟩
  intro q membership
  simp only [List.mem_singleton] at membership
  subst q
  simpa only [quotient] using nontrivial

theorem combined_probe_accepts (factors : List Nat)
    (valid : ∀ q ∈ factors, q.Prime ∧ q ∣ attackOrder) :
    accepted attackOrder factors 1000 = true := by
  obtain ⟨offCurve, nonzero, projection, period, primeDivisors⟩ :=
    combined_host_probe_valid
  have inputNonzero : (1000 : F) ≠ 0 := by decide
  simp only [accepted, decide_eq_true_eq]
  dsimp only [twistOrder, attackOrder]
  norm_num only [Nat.cast_ofNat]
  rw [projection]
  refine ⟨inputNonzero, offCurve, nonzero, period, ?_⟩
  intro q member
  exact primeDivisors q (valid q member).1 (valid q member).2

theorem prime_scan_cannot_exhaust (order : Nat) (positive : 0 < order)
    (projected : Nat)
    (probe : PrimeProbe (6 : F) (projected : F) order) :
    (scan field 2 (accepted order [order])).isSome := by
  apply scan_isSome_of_witness field 2 4 (accepted order [order])
    (by decide)
  simpa [field] using prime_probe_accepts order positive 6 projected probe

theorem combined_scan_cannot_exhaust (factors : List Nat)
    (valid : ∀ q ∈ factors, q.Prime ∧ q ∣ attackOrder) :
    (scan field 1000 (accepted attackOrder factors)).isSome := by
  apply scan_isSome_of_witness field 1000 0
    (accepted attackOrder factors) (by decide)
  simpa [field] using combined_probe_accepts factors valid

theorem published_prime_host_scans_succeed :
    ∀ order ∈ [11, 107, 197, 1621, 105143, 405373, 2323367],
      (scan field 2 (accepted order [order])).isSome := by
  intro order member
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact prime_scan_cannot_exhaust 11 (by decide) _ probe11
  · exact prime_scan_cannot_exhaust 107 (by decide) _ probe107
  · exact prime_scan_cannot_exhaust 197 (by decide) _ probe197
  · exact prime_scan_cannot_exhaust 1621 (by decide) _ probe1621
  · exact prime_scan_cannot_exhaust 105143 (by decide) _ probe105143
  · exact prime_scan_cannot_exhaust 405373 (by decide) _ probe405373
  · exact prime_scan_cannot_exhaust 2323367 (by decide) _ probe2323367

private def publishedFactors : List Nat :=
  [11, 107, 197, 1621, 105143, 405373, 2323367]

theorem published_factors_are_exact_prime_divisors (q : Nat) :
    q ∈ publishedFactors ↔ q.Prime ∧ q ∣ attackOrder := by
  constructor
  · intro member
    simp only [publishedFactors, List.mem_cons, List.not_mem_nil, or_false]
      at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals constructor <;> norm_num [attackOrder]
  · rintro ⟨prime, divides⟩
    rcases attack_prime_factor_cases q prime divides with
      h | h | h | h | h | h | h
    all_goals simp [publishedFactors, h]

theorem published_combined_host_scan_succeeds :
    (scan field 1000 (accepted attackOrder publishedFactors)).isSome := by
  apply combined_scan_cannot_exhaust
  intro q member
  exact (published_factors_are_exact_prime_divisors q).mp member

end Cryptopals.ConcreteChallenge60HostPredicate
