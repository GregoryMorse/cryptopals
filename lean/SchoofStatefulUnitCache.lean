import SchoofTraceQueries
import SchoofPreparedHost

/-! A positive unit cache is updated at each reached zero test. Its actual
hit/miss/insert behavior preserves the entire adaptive trace, including the
coordinate of the first requested split. Accepted fresh entries correspond
to the handwritten inverse remainder-one guard, not a unit-cache axiom. -/
namespace Cryptopals.SchoofStatefulUnitCache

open Polynomial
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerZeroCache
open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofIntegerOperations
open Cryptopals.SchoofIntegerExceptions
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofQueryProgram
open Cryptopals.SchoofTraceQueries

noncomputable def query (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (cache : Cache p initial norm) (value : Coordinate) :
    Option Bool × Cache p initial norm := by
  classical
  exact if value.constant = [] ∧ value.timesY = [] then (some true, cache)
    else if value ∈ cache.entries then (some false, cache)
    else if unit : sourceMonicGcd p (norm value) (initial ++ [1]) = [1] then
      (some false, insert p initial norm cache value unit)
    else (none, cache)

theorem query_cached (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (cache : Cache p initial norm) (value : Coordinate) :
    (query p initial norm cache value).1 = cachedZeroTest p initial norm cache value := by
  classical
  unfold query cachedZeroTest
  split_ifs <;> rfl

theorem query_uncached (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (cache : Cache p initial norm) (value : Coordinate) :
    (query p initial norm cache value).1 = zeroTestWith p initial norm value := by
  rw [query_cached, cachedZeroTest_eq_uncached]

theorem query_inverse_guard_iff (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (cache : Cache p initial norm) (value : Coordinate)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (normCanonical : normalizeFieldArray p (norm value) = norm value)
    (nonempty : ¬ (value.constant = [] ∧ value.timesY = [])) :
    (query p initial norm cache value).1 = some false ↔
      ∃ inverse : List Int, (sourceDivisionResult p initial
        (multiplyIntegerLoops p (norm value) inverse) 1 1 (by simp)).2 = [1] := by
  classical
  rw [query_uncached, inverse_guard_exists_iff_gcd_one p initial (norm value)
    positive parentCanonical normCanonical]
  simp only [zeroTestWith, ite_eq_right nonempty]
  split_ifs <;> simp_all

theorem query_failure_state (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (cache : Cache p initial norm) (value : Coordinate)
    (failed : (query p initial norm cache value).1 = none) :
    (query p initial norm cache value).2 = cache := by
  classical
  unfold query at *
  split_ifs at *; simp_all

theorem query_hit (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (cache : Cache p initial norm) (value : Coordinate)
    (nonempty : ¬ (value.constant = [] ∧ value.timesY = [])) (member : value ∈ cache.entries) :
    query p initial norm cache value = (some false, cache) := by
  classical
  simp only [query, ite_eq_right nonempty, ite_eq_left member]

theorem query_fresh_insert (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (cache : Cache p initial norm) (value : Coordinate)
    (nonempty : ¬ (value.constant = [] ∧ value.timesY = [])) (missing : value ∉ cache.entries)
    (unit : sourceMonicGcd p (norm value) (initial ++ [1]) = [1]) :
    query p initial norm cache value = (some false, insert p initial norm cache value unit) := by
  classical
  simp only [query, ite_eq_right nonempty, ite_eq_right missing, dite_eq_left unit]

noncomputable def uncachedOps (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (reduce : List Int → List Int) (norm : Coordinate → List Int) : Arithmetic Coordinate :=
  integerOps p reduce f (zeroTestWith p initial norm)

private theorem query_ops_same (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (reduce : List Int → List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate) :
    (query p initial norm cache value).1 = (uncachedOps p initial f reduce norm).isZero value :=
  query_uncached p initial norm cache value

noncomputable def traceWithCache (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (reduce : List Int → List Int) (norm : Coordinate → List Int)
    (a : Coordinate) (characteristic ell : Nat) (point image second : SchoofProjective.Point Coordinate)
    (cache : Cache p initial norm) :
    Outcome (uncachedOps p initial f reduce norm) (List Nat) × Cache p initial norm :=
  evalStateful (uncachedOps p initial f reduce norm) (query p initial norm)
    (query_ops_same p initial f reduce norm)
    (traceProgram (uncachedOps p initial f reduce norm) a characteristic ell point image second) cache

theorem traceWithCache_result (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (reduce : List Int → List Int) (norm : Coordinate → List Int)
    (a : Coordinate) (characteristic ell : Nat) (point image second : SchoofProjective.Point Coordinate)
    (cache : Cache p initial norm) :
    (traceWithCache p initial f reduce norm a characteristic ell point image second cache).1 =
      traceScan (uncachedOps p initial f reduce norm) a characteristic ell point image second := by
  exact (evalStateful_erases (uncachedOps p initial f reduce norm) (query p initial norm)
    (query_ops_same p initial f reduce norm) _ cache).trans
      (eval_traceProgram (uncachedOps p initial f reduce norm) a characteristic ell point image second)

theorem host_ops_uncached (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (cache : Cache p initial
      (fun value => (host backend p initial f).model.norm value.constant value.timesY)) :
    (host backend p initial f).arithmetic cache = uncachedOps p initial f (reducer backend p initial)
      (fun value => (host backend p initial f).model.norm value.constant value.timesY) := by
  cases backend <;> apply congrArg (integerOps p _ f) <;> funext value
  all_goals exact cachedZeroTest_eq_uncached p initial _ cache value

private theorem trace_heq_of_ops_eq {R : Type*} (left right : Arithmetic R) (same : left = right)
    (a : R) (characteristic ell : Nat) (point image second : SchoofProjective.Point R) :
    HEq (traceScan left a characteristic ell point image second)
      (traceScan right a characteristic ell point image second) := by
  cases same
  rfl

theorem traceWithCache_host_heq (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (a : Coordinate) (characteristic ell : Nat) (point image second : SchoofProjective.Point Coordinate)
    (cache : Cache p initial
      (fun value => (host backend p initial f).model.norm value.constant value.timesY)) :
    HEq (traceWithCache p initial f (reducer backend p initial)
        (fun value => (host backend p initial f).model.norm value.constant value.timesY)
        a characteristic ell point image second cache).1
      (traceScan ((host backend p initial f).arithmetic cache) a characteristic ell point image second) := by
  exact (heq_of_eq (traceWithCache_result p initial f (reducer backend p initial) _ a characteristic ell
    point image second cache)).trans
      (trace_heq_of_ops_eq _ _ (host_ops_uncached backend p initial f cache).symm
        a characteristic ell point image second)

theorem traceWithCache_host_erases (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (a : Coordinate) (characteristic ell : Nat) (point image second : SchoofProjective.Point Coordinate)
    (cache : Cache p initial
      (fun value => (host backend p initial f).model.norm value.constant value.timesY)) :
    (traceWithCache p initial f (reducer backend p initial)
        (fun value => (host backend p initial f).model.norm value.constant value.timesY)
        a characteristic ell point image second cache).1.erase =
      (traceScan ((host backend p initial f).arithmetic cache) a characteristic ell point image second).erase := by
  rw [traceWithCache_result, erase_traceScan, erase_traceScan, host_ops_uncached]

end Cryptopals.SchoofStatefulUnitCache
