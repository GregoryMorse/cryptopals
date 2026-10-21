import SchoofIntegerZeroCache

set_option autoImplicit false

/-! Thread a component-local positive-unit cache through an ordered list
of source zero tests. An inverse-certified insertion may change which
branch supplies `false`, but it cannot change any Boolean result or the
first operand that requests a split. -/
namespace Cryptopals.SchoofIntegerZeroCacheRun

open SchoofIntegerZeroTest SchoofIntegerZeroCache
open SchoofIntBridge

noncomputable def step (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate) :
    Except Coordinate (Bool × Cache p initial norm) := by
  classical
  exact if empty : value.constant = [] ∧ value.timesY = [] then
      .ok (true, cache)
    else if hit : value ∈ cache.entries then
      .ok (false, cache)
    else if unit : sourceMonicGcd p (norm value) (initial ++ [1]) = [1] then
      .ok (false, insert p initial norm cache value unit)
    else .error value

noncomputable def statelessStep (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (value : Coordinate) : Except Coordinate Bool :=
  match zeroTestWith p initial norm value with
  | some bit => .ok bit
  | none => .error value

theorem step_empty (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate)
    (empty : value.constant = [] ∧ value.timesY = []) :
    step p initial norm cache value = .ok (true, cache) := by
  simp [step, empty]

theorem step_cache_hit (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate)
    (nonempty : ¬(value.constant = [] ∧ value.timesY = []))
    (hit : value ∈ cache.entries) :
    step p initial norm cache value = .ok (false, cache) := by
  simp [step, nonempty, hit]

theorem step_fresh_inverse (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate)
    (inverse : List Int)
    (nonempty : ¬(value.constant = [] ∧ value.timesY = []))
    (miss : value ∉ cache.entries)
    (accepted : (sourceDivisionResult p initial
      (multiplyIntegerLoops p (norm value) inverse) 1 1 (by simp)).2 = [1]) :
    step p initial norm cache value =
      .ok (false, insertFromInverse p initial norm cache value
        inverse accepted) := by
  have unit := gcd_one_of_inverse_guard p initial (norm value) inverse accepted
  simp [step, nonempty, miss, unit, insertFromInverse]

theorem step_first_split (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate)
    (nonempty : ¬(value.constant = [] ∧ value.timesY = []))
    (miss : value ∉ cache.entries)
    (nonunit : sourceMonicGcd p (norm value) (initial ++ [1]) ≠ [1]) :
    step p initial norm cache value = .error value := by
  simp [step, nonempty, miss, nonunit]

theorem step_error_operand (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value failed : Coordinate)
    (returned : step p initial norm cache value = .error failed) :
    failed = value := by
  classical
  simp only [step] at returned
  split_ifs at returned; cases returned
  rfl

theorem step_erased (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate) :
    (step p initial norm cache value).map Prod.fst =
      statelessStep p initial norm value := by
  classical
  by_cases empty : value.constant = [] ∧ value.timesY = []
  · simp [step, statelessStep, zeroTestWith, empty, Except.map]
  · by_cases hit : value ∈ cache.entries
    · have unit := cache.valid value hit
      simp [step, statelessStep, zeroTestWith, empty, hit, unit, Except.map]
    · by_cases unit : sourceMonicGcd p (norm value) (initial ++ [1]) = [1]
      · simp [step, statelessStep, zeroTestWith, empty, hit, unit, Except.map]
      · simp [step, statelessStep, zeroTestWith, empty, hit, unit, Except.map]

theorem step_ok_cachedZeroTest (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate)
    (bit : Bool) (updated : Cache p initial norm)
    (returned : step p initial norm cache value = .ok (bit, updated)) :
    cachedZeroTest p initial norm cache value = some bit := by
  have erased := step_erased p initial norm cache value
  rw [returned] at erased
  have stateless : statelessStep p initial norm value = .ok bit := by
    simpa [Except.map] using erased.symm
  rw [cachedZeroTest_eq_uncached]
  cases tested : zeroTestWith p initial norm value with
  | none => simp [statelessStep, tested] at stateless
  | some observed =>
      have equal : observed = bit := by
        simpa [statelessStep, tested] using stateless
      simp [equal]

theorem step_success_same_bit (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (firstCache firstUpdated secondCache secondUpdated :
      Cache p initial norm) (value : Coordinate)
    (firstBit secondBit : Bool)
    (first : step p initial norm firstCache value =
      .ok (firstBit, firstUpdated))
    (second : step p initial norm secondCache value =
      .ok (secondBit, secondUpdated)) :
    firstBit = secondBit := by
  have hFirst := step_ok_cachedZeroTest p initial norm firstCache
    value firstBit firstUpdated first
  have hSecond := step_ok_cachedZeroTest p initial norm secondCache
    value secondBit secondUpdated second
  rw [cachedZeroTest_eq_uncached] at hFirst hSecond
  exact Option.some.inj (hFirst.symm.trans hSecond)

theorem statelessStep_ok_with_cache (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate) (bit : Bool)
    (returned : statelessStep p initial norm value = .ok bit) :
    ∃ updated : Cache p initial norm,
      step p initial norm cache value = .ok (bit, updated) := by
  have erased := step_erased p initial norm cache value
  rw [returned] at erased
  cases call : step p initial norm cache value with
  | error failed =>
      simp [call, Except.map] at erased
  | ok pair =>
      obtain ⟨observed, updated⟩ := pair
      have equal : observed = bit := by
        simpa [call, Except.map] using erased
      subst observed
      exact ⟨updated, rfl⟩

theorem step_error_cached_none (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value failed : Coordinate)
    (returned : step p initial norm cache value = .error failed) :
    cachedZeroTest p initial norm cache value = none := by
  have erased := step_erased p initial norm cache value
  rw [returned] at erased
  have stateless : statelessStep p initial norm value = .error failed := by
    simpa [Except.map] using erased.symm
  rw [cachedZeroTest_eq_uncached]
  cases result : zeroTestWith p initial norm value with
  | none => rfl
  | some bit => simp [statelessStep, result] at stateless

noncomputable def runCached (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) :
    List Coordinate → Except Coordinate (List Bool × Cache p initial norm)
  | [] => .ok ([], cache)
  | value :: rest =>
      match step p initial norm cache value with
      | .error failed => .error failed
      | .ok (bit, next) =>
          match runCached p initial norm next rest with
          | .error failed => .error failed
          | .ok (bits, finalCache) => .ok (bit :: bits, finalCache)

noncomputable def runStateless (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int) :
    List Coordinate → Except Coordinate (List Bool)
  | [] => .ok []
  | value :: rest =>
      match statelessStep p initial norm value with
      | .error failed => .error failed
      | .ok bit =>
          match runStateless p initial norm rest with
          | .error failed => .error failed
          | .ok bits => .ok (bit :: bits)

theorem runCached_erased (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (values : List Coordinate) (cache : Cache p initial norm) :
    (runCached p initial norm cache values).map Prod.fst =
      runStateless p initial norm values := by
  induction values generalizing cache with
  | nil => simp [runCached, runStateless, Except.map]
  | cons value rest ih =>
      cases result : step p initial norm cache value with
      | error failed =>
          have erased := step_erased p initial norm cache value
          rw [result] at erased
          have stateless : statelessStep p initial norm value = .error failed := by
            simpa [Except.map] using erased.symm
          simp [runCached, runStateless, result, stateless, Except.map]
      | ok pair =>
          obtain ⟨bit, next⟩ := pair
          have erased := step_erased p initial norm cache value
          rw [result] at erased
          have stateless : statelessStep p initial norm value = .ok bit := by
            simpa [Except.map] using erased.symm
          cases tail : runCached p initial norm next rest with
          | error failed =>
              have tailStateless : runStateless p initial norm rest = .error failed := by
                simpa [tail, Except.map] using (ih next).symm
              simp [runCached, runStateless, result, stateless, tail,
                tailStateless, Except.map]
          | ok pair =>
              obtain ⟨bits, finalCache⟩ := pair
              have tailStateless : runStateless p initial norm rest = .ok bits := by
                simpa [tail, Except.map] using (ih next).symm
              simp [runCached, runStateless, result, stateless, tail,
                tailStateless, Except.map]

theorem first_split_iff (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (values : List Coordinate) (cache : Cache p initial norm)
    (failed : Coordinate) :
    runCached p initial norm cache values = .error failed ↔
      runStateless p initial norm values = .error failed := by
  have erased := runCached_erased p initial norm values cache
  cases result : runCached p initial norm cache values with
  | error first =>
      have stateless : runStateless p initial norm values = .error first := by
        simpa [result, Except.map] using erased.symm
      simp [stateless]
  | ok pair =>
      obtain ⟨bits, finalCache⟩ := pair
      simp [result, Except.map] at erased ⊢
      rw [← erased]
      simp

/-- After a nonzero result, the host may test the same coordinate again
    (the adder's doubling path does this for z). The second test is a
    cache hit, so it returns false without changing the cache. -/
theorem step_false_repeats (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache next : Cache p initial norm) (value : Coordinate)
    (first : step p initial norm cache value = .ok (false, next)) :
    step p initial norm next value = .ok (false, next) := by
  classical
  by_cases empty : value.constant = [] ∧ value.timesY = []
  · simp [step, empty] at first
  · by_cases hit : value ∈ cache.entries
    · have same : next = cache := by
        simpa [step, empty, hit] using first.symm
      subst next
      exact step_cache_hit p initial norm cache value empty hit
    · by_cases unit : sourceMonicGcd p (norm value) (initial ++ [1]) = [1]
      · have same : next = insert p initial norm cache value unit := by
          simpa [step, empty, hit, unit] using first.symm
        subst next
        have member : value ∈
            (insert p initial norm cache value unit).entries := by
          simp [SchoofIntegerZeroCache.insert]
        exact step_cache_hit p initial norm _ value empty member
      · simp [step, empty, hit, unit] at first

end Cryptopals.SchoofIntegerZeroCacheRun
