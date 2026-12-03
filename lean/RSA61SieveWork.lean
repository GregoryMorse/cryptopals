import GeneratedRSA61Search
import Mathlib.Data.Nat.Sqrt

set_option autoImplicit false
set_option Elab.async false

/-! Counted companion for every generated small-prime sieve. The
result is the source `List.filter`; the charge covers every possible
trial divisor position, including rejected candidates. -/
namespace Cryptopals.RSA61SieveWork

open GeneratedRSA61Search
open DuplicateRSA61TrialPrime

def filterCounted (predicate : Nat → Bool) (price : Nat → Nat) :
    List Nat → List Nat × Nat
  | [] => ([], 0)
  | value :: rest =>
      let tail := filterCounted predicate price rest
      (if predicate value then value :: tail.1 else tail.1,
        price value + tail.2)

theorem filter_counted_value (predicate : Nat → Bool)
    (price : Nat → Nat) (values : List Nat) :
    (filterCounted predicate price values).1 = values.filter predicate := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
      simp only [filterCounted, List.filter_cons, ih]

theorem filter_counted_cost_le (predicate : Nat → Bool)
    (price : Nat → Nat) (values : List Nat) (unit : Nat)
    (bounded : ∀ value ∈ values, price value ≤ unit) :
    (filterCounted predicate price values).2 ≤ values.length * unit := by
  induction values with
  | nil => simp [filterCounted]
  | cons value rest ih =>
      have head := bounded value (by simp)
      have tail := ih (fun x inside => bounded x (by simp [inside]))
      simp only [filterCounted, List.length_cons, Nat.add_mul, one_mul]
      omega

def trialPrice (value : Nat) : Nat := value.sqrt + 1

def primesInCounted (start count : Nat) : List Nat × Nat :=
  filterCounted trialPrime trialPrice
    ((List.range count).map (fun offset => start + offset))

theorem primes_in_counted_value (start count : Nat) :
    (primesInCounted start count).1 = primesIn start count := by
  exact filter_counted_value _ _ _

theorem trial_price_le_246 (value : Nat) (upper : value < 60001) :
    trialPrice value ≤ 246 := by
  have root : value.sqrt < 246 := Nat.sqrt_lt.mpr (by omega)
  unfold trialPrice
  omega

theorem primes_in_counted_cost (start count : Nat)
    (inside : start + count ≤ 60001) :
    (primesInCounted start count).2 ≤ count * 246 := by
  have bounded : ∀ value ∈
      (List.range count).map (fun offset => start + offset),
      trialPrice value ≤ 246 := by
    intro value member
    obtain ⟨offset, inRange, equal⟩ := List.mem_map.mp member
    apply trial_price_le_246 value
    have bound := List.mem_range.mp inRange
    omega
  simpa only [primesInCounted, List.length_map, List.length_range] using
    filter_counted_cost_le trialPrime trialPrice
      ((List.range count).map (fun offset => start + offset)) 246 bounded

def sieveWork : Nat :=
  (primesInCounted 57500 72).2 + (primesInCounted 59000 52).2 +
  (primesInCounted 57500 1001).2 + (primesInCounted 59000 1001).2

theorem all_sieve_work_le : sieveWork ≤ 2126 * 246 := by
  have pBase := primes_in_counted_cost 57500 72 (by decide)
  have qBase := primes_in_counted_cost 59000 52 (by decide)
  have pPool := primes_in_counted_cost 57500 1001 (by decide)
  have qPool := primes_in_counted_cost 59000 1001 (by decide)
  unfold sieveWork
  omega

end Cryptopals.RSA61SieveWork
