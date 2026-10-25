import IntegerCoordinateFilter
import ConcreteChallenge60HostPredicate

set_option autoImplicit false

/-! Pure arithmetic instantiation of the complete filtered integer scan.
Existing geometric seed certificates are transported through the actual
manual integer predicate, including the returned projection and work. -/
namespace Cryptopals.ConcreteIntegerCoordinateFilter

open Cryptopals.IntegerCoordinateFilter
open Cryptopals.ConcreteChallenge60HostPredicate
open Cryptopals.ConcreteChallenge60TwistSearch

abbrev modulus : Nat := 233970423115425145524320034830162017933
abbrev total : Nat := 233970423115425145549737651362517029924
abbrev combinedOrder : Nat := 37220200115549684379403037
def factors : List Nat := [11, 107, 197, 1621, 105143, 405373, 2323367]

private instance : Fact (Nat.Prime modulus) := ⟨PrattField.published_field_prime_literal⟩

def parameters (order : Nat) (divisors : List Nat) : Parameters := ⟨534, total, order, 128, divisors⟩

theorem field_acceptance_eq (order : Nat) (divisors : List Nat) (input : Nat) :
    fieldAccepts modulus (parameters order divisors) input = accepted order divisors input := by
  rfl

theorem integer_acceptance_eq (order : Nat) (divisors : List Nat) (input : Nat) (within : input < modulus) :
    accepts modulus (parameters order divisors) input = accepted order divisors input := by
  rw [accepts_field modulus (by decide) _ input within, field_acceptance_eq]

theorem prime_seed_accepted (order : Nat) (member : order ∈ factors) :
    fieldAccepts modulus (parameters order [order]) 6 = true := by
  rw [field_acceptance_eq]
  simp only [factors, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact prime_probe_accepts 11 (by decide) _ _ probe11
  · exact prime_probe_accepts 107 (by decide) _ _ probe107
  · exact prime_probe_accepts 197 (by decide) _ _ probe197
  · exact prime_probe_accepts 1621 (by decide) _ _ probe1621
  · exact prime_probe_accepts 105143 (by decide) _ _ probe105143
  · exact prime_probe_accepts 405373 (by decide) _ _ probe405373
  · exact prime_probe_accepts 2323367 (by decide) _ _ probe2323367

theorem combined_seed_accepted :
    fieldAccepts modulus (parameters combinedOrder factors) 1000 = true := by
  rw [field_acceptance_eq]
  apply combined_probe_accepts
  intro q member
  exact (published_factors_are_exact_prime_divisors q).1 member

theorem prime_integer_seed (order : Nat) (member : order ∈ factors) :
    accepts modulus (parameters order [order]) 6 = true := by
  rw [accepts_field modulus (by decide) _ 6 (by decide)]
  exact prime_seed_accepted order member

theorem combined_integer_seed :
    accepts modulus (parameters combinedOrder factors) 1000 = true := by
  rw [accepts_field modulus (by decide) _ 1000 (by decide)]
  exact combined_seed_accepted

theorem prime_scan_total (order : Nat) (member : order ∈ factors) (start : Nat) :
    ∃ candidate next,
      (scan modulus (parameters order [order]) modulus start).1 = some (candidate, next) :=
  full_scan_complete modulus (by decide) _ start 6 (by decide) (prime_seed_accepted order member)

theorem combined_scan_total (start : Nat) :
    ∃ candidate next,
      (scan modulus (parameters combinedOrder factors) modulus start).1 = some (candidate, next) :=
  full_scan_complete modulus (by decide) _ start 1000 (by decide) combined_seed_accepted

theorem prime_scan_five_tests (order : Nat) (member : order ∈ factors) :
    ∃ candidate next,
      (scan modulus (parameters order [order]) modulus 2).1 = some (candidate, next) ∧
      (scan modulus (parameters order [order]) modulus 2).2 ≤ 5 ∧ next ≤ 7 := by
  have found := scan_before_witness modulus (by decide) (parameters order [order]) 2 6
    (by decide) (prime_seed_accepted order member)
  simpa only [CyclicCoordinateEnumeration.offsetFor, show 2 % modulus = 2 by decide,
    show ¬6 < 2 by decide, ↓reduceIte, Nat.reduceSub, Nat.reduceAdd] using found

theorem combined_scan_one_test :
    ∃ candidate next,
      (scan modulus (parameters combinedOrder factors) modulus 1000).1 = some (candidate, next) ∧
      (scan modulus (parameters combinedOrder factors) modulus 1000).2 ≤ 1 ∧ next ≤ 1001 := by
  have found := scan_before_witness modulus (by decide) (parameters combinedOrder factors) 1000 1000
    (by decide) combined_seed_accepted
  simpa only [CyclicCoordinateEnumeration.offsetFor, show 1000 % modulus = 1000 by decide,
    Nat.lt_irrefl, ↓reduceIte, Nat.sub_self, Nat.zero_add, Nat.add_zero, Nat.reduceAdd] using found

theorem earlier_coordinates_lift (input : Nat) (member : input ∈ [2, 3, 4, 5]) :
    ∃ ordinate : ZMod modulus, ordinate ^ 2 = MontgomeryLadder.rhs 534 (input : ZMod modulus) := by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl
  · exact ⟨108014279961935920697758918465828980804, by decide⟩
  · exact ⟨21739813935231595752250109445154806560, by decide⟩
  · exact ⟨85518893674295321206118380980485522083, by decide⟩
  · exact ⟨63815774798368528298887426128354026124, by decide⟩

theorem earlier_coordinates_reject (order : Nat) (divisors : List Nat) (input : Nat)
    (member : input ∈ [2, 3, 4, 5]) : accepts modulus (parameters order divisors) input = false := by
  apply curve_coordinate_rejected modulus (by decide)
  exact earlier_coordinates_lift input member

theorem prime_scan_exact (order : Nat) (member : order ∈ factors) :
    scan modulus (parameters order [order]) modulus 2 =
      (some (projected modulus (parameters order [order]) 6, 7), 5) := by
  obtain ⟨candidate, next, found, bound, _⟩ := prime_scan_five_tests order member
  obtain ⟨offset, _, probeFound, cursor, count, _⟩ :=
    scan_first modulus (parameters order [order]) modulus 2 candidate next found
  have small : offset ≤ 4 := by omega
  have sevenWithin : 7 < modulus := by decide
  have reduced : (2 + offset) % modulus = 2 + offset := Nat.mod_eq_of_lt (by omega)
  rw [reduced] at probeFound
  have accepted := (probe_some_iff modulus (parameters order [order]) _ candidate).1 probeFound
  have offsetExact : offset = 4 := by
    by_contra different
    have earlier : 2 + offset ∈ [2, 3, 4, 5] := by
      simp only [List.mem_cons, List.not_mem_nil, or_false]
      omega
    have rejected := earlier_coordinates_reject order [order] (2 + offset) earlier
    rw [accepted.1] at rejected
    contradiction
  have candidateExact : candidate = projected modulus (parameters order [order]) 6 := by
    simpa only [offsetExact, Nat.reduceAdd] using accepted.2.symm
  have nextExact : next = 7 := by omega
  apply Prod.ext
  · simpa only [candidateExact, nextExact] using found
  · omega

theorem combined_scan_exact :
    scan modulus (parameters combinedOrder factors) modulus 1000 =
      (some (projected modulus (parameters combinedOrder factors) 1000, 1001), 1) := by
  obtain ⟨candidate, next, found, bound, _⟩ := combined_scan_one_test
  obtain ⟨offset, _, probeFound, cursor, count, _⟩ :=
    scan_first modulus (parameters combinedOrder factors) modulus 1000 candidate next found
  have offsetExact : offset = 0 := by omega
  have reduced : (1000 + offset) % modulus = 1000 := by rw [offsetExact]; decide
  rw [reduced] at probeFound
  have candidateExact := ((probe_some_iff modulus (parameters combinedOrder factors) _ candidate).1 probeFound).2.symm
  have nextExact : next = 1001 := by omega
  apply Prod.ext
  · simpa only [candidateExact, nextExact] using found
  · omega

theorem published_call_width (order : Nat) (divisors : List Nat) :
    (parameters order divisors).width = modulus.size := by
  change 128 = modulus.size
  decide

theorem published_total_fits (order : Nat) (divisors : List Nat) :
    (parameters order divisors).total < 2 ^ (parameters order divisors).width := by
  change total < 2 ^ 128
  decide

theorem prime_order_fits (order : Nat) (member : order ∈ factors) :
    order < 2 ^ (parameters order [order]).width := by
  simp only [factors, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals decide

theorem combined_order_fits : combinedOrder < 2 ^ (parameters combinedOrder factors).width := by decide

theorem projection_from_equation (order : Nat) (divisors : List Nat) (input candidate : Nat)
    (bounded : candidate < modulus)
    (equation : MontgomeryLadder.hostLadderX (534 : ConcreteCurve.F) (input : ConcreteCurve.F)
      (total / order) 128 = (candidate : ConcreteCurve.F)) :
    projected modulus (parameters order divisors) input = candidate := by
  calc
    _ = (MontgomeryLadder.hostLadderX (534 : ConcreteCurve.F) (input : ConcreteCurve.F)
          (total / order) 128).val := projected_value modulus (parameters order divisors) input
    _ = candidate := by
      rw [equation, ZMod.val_natCast]
      exact Nat.mod_eq_of_lt bounded

def primeProjection (order : Nat) : Nat :=
  match order with
  | 11 => 173527332646559565669040569905840307859
  | 107 => 215154098129284057249603159073175023533
  | 197 => 52396524416597651409496864644031797999
  | 1621 => 130899696053598384967121774002506011072
  | 105143 => 40849869740882110723072970343589825
  | 405373 => 180463862953742215773752531127002241311
  | 2323367 => 221386548360177329638911329950626002622
  | _ => 0

theorem prime_projection_value (order : Nat) (member : order ∈ factors) :
    projected modulus (parameters order [order]) 6 = primeProjection order := by
  simp only [factors, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact projection_from_equation _ _ _ _ (by decide) probe11.2.2.2.1
  · exact projection_from_equation _ _ _ _ (by decide) probe107.2.2.2.1
  · exact projection_from_equation _ _ _ _ (by decide) probe197.2.2.2.1
  · exact projection_from_equation _ _ _ _ (by decide) probe1621.2.2.2.1
  · exact projection_from_equation _ _ _ _ (by decide) probe105143.2.2.2.1
  · exact projection_from_equation _ _ _ _ (by decide) probe405373.2.2.2.1
  · exact projection_from_equation _ _ _ _ (by decide) probe2323367.2.2.2.1

theorem combined_projection_value :
    projected modulus (parameters combinedOrder factors) 1000 = 215088489666258238760691880172832029182 :=
  projection_from_equation _ _ _ _ (by decide)
    ConcreteChallenge60TwistCombinedExact.combined_host_probe_valid.2.2.1

theorem prime_scan_published (order : Nat) (member : order ∈ factors) :
    scan modulus (parameters order [order]) modulus 2 = (some (primeProjection order, 7), 5) := by
  rw [prime_scan_exact order member, prime_projection_value order member]

theorem combined_scan_published :
    scan modulus (parameters combinedOrder factors) modulus 1000 =
      (some (215088489666258238760691880172832029182, 1001), 1) := by
  rw [combined_scan_exact, combined_projection_value]

end Cryptopals.ConcreteIntegerCoordinateFilter
