import PaddingMultiLinearWork47

set_option autoImplicit false

namespace Cryptopals.PaddingSingleWindowWork47

open PaddingIntervals PaddingOracleSourceTrace PaddingSourceSingle
open PaddingSourceController PaddingRefinementWork47
open PaddingMultiLinearWork47
open PaddingSourceSeek PaddingSourceScan
open PaddingAdaptiveRefine47

/-- The final accepted band in a consecutive single-interval search has the
    quotient indexed by the length of the recorded band list. -/
theorem singleShape_terminal_bounds (bands : List Band)
    (interval : Interval) (modulus b first hit : Int)
    (accepts : Int → Prop)
    (shape : SingleShape modulus b interval first hit bands)
    (responses : ∀ band ∈ bands, BandResponses accepts band) :
    let quotient := first + (bands.length : Int) - 1
    ceilDiv (2 * b + quotient * modulus) interval.2 ≤ hit ∧
      hit ≤ (3 * b - 1 + quotient * modulus) / interval.1 := by
  induction bands generalizing first with
  | nil => exact False.elim shape
  | cons band rest ih =>
      change band.quotient = some first ∧
        band.first = ceilDiv (2 * b + first * modulus) interval.2 ∧
        band.last = (3 * b - 1 + first * modulus) / interval.1 ∧
        (match band.accepted with
         | none => SingleShape modulus b interval (first + 1) hit rest
         | some value => value = hit ∧ rest = []) at shape
      obtain ⟨_, bandFirst, bandLast, tail⟩ := shape
      cases accepted : band.accepted with
      | none =>
          rw [accepted] at tail
          have restResponses :
              ∀ item ∈ rest, BandResponses accepts item := by
            intro item member
            exact responses item (List.mem_cons_of_mem _ member)
          have later := ih (first + 1) tail restResponses
          have quotientEq : first + 1 + (rest.length : Int) - 1 =
              first + ((band :: rest).length : Int) - 1 := by
            simp only [List.length_cons, Nat.cast_add, Nat.cast_one]
            omega
          simpa only [quotientEq] using later
      | some value =>
          rw [accepted] at tail
          obtain ⟨same, empty⟩ := tail
          subst value
          subst rest
          have response := responses band (by simp)
          dsimp [BandResponses] at response
          rw [accepted] at response
          have bounds := response.2
          change band.first ≤ hit ∧ hit ≤ band.last ∧ accepts hit at bounds
          have quotientEq : first + (([band] : List Band).length : Int) - 1 =
              first := by simp
          dsimp only
          rw [quotientEq, ← bandFirst, ← bandLast]
          exact ⟨bounds.1, bounds.2.1⟩

theorem seek_absent_windows_eq_skipped_length (interval : Interval)
    (modulus b first : Int) (fuel : Nat)
    (absent : (seek interval modulus b first fuel).answer = none) :
    (seek interval modulus b first fuel).windows =
      (seek interval modulus b first fuel).skipped.length := by
  induction fuel generalizing first with
  | zero => rfl
  | succ fuel ih =>
      by_cases valid : (window interval modulus b first).first ≤
          (window interval modulus b first).last
      · rw [seek, ite_eq_left valid] at absent
        cases absent
      · rw [seek, ite_eq_right valid] at absent ⊢
        dsimp only at absent ⊢
        have later := ih (first + 1) absent
        simpa only [List.length_cons] using congrArg (· + 1) later

/-- The recorded window count is exactly the number of quotient bands,
    including skipped empty windows. -/
theorem search_windows_eq_bands_length (oracle : Int → Bool)
    (interval : Interval) (modulus b first : Int) (fuel : Nat) :
    (search oracle interval modulus b first fuel).windows =
      (search oracle interval modulus b first fuel).bands.length := by
  induction fuel using Nat.strongRecOn generalizing first with
  | ind fuel ih =>
      cases fuel with
      | zero => simp [search]
      | succ budget =>
          cases located : (seek interval modulus b first (3 * b).toNat).answer with
          | none =>
              rw [search, located]
              exact seek_absent_windows_eq_skipped_length interval modulus b
                first (3 * b).toNat located
          | some quotient =>
              have locatedLength :=
                (found_shape interval modulus b first quotient
                  (3 * b).toNat located).2.2
              cases scanned : (scan oracle
                  (window interval modulus b quotient).first
                  (window interval modulus b quotient).last
                  (budget + 1)).answer with
              | some hit =>
                  rw [search, located]
                  dsimp only
                  rw [scanned]
                  simp only [List.length_append, List.length_singleton]
                  omega
              | none =>
                  by_cases remaining :
                      (scan oracle (window interval modulus b quotient).first
                        (window interval modulus b quotient).last
                        (budget + 1)).calls < budget + 1
                  · by_cases progress : 0 <
                        (scan oracle (window interval modulus b quotient).first
                          (window interval modulus b quotient).last
                          (budget + 1)).calls
                    · have later := ih
                        (budget + 1 -
                          (scan oracle (window interval modulus b quotient).first
                            (window interval modulus b quotient).last
                            (budget + 1)).calls)
                        (by omega) (quotient + 1)
                      rw [search, located]
                      dsimp only
                      rw [scanned, dite_eq_left remaining,
                        dite_eq_left progress]
                      simp only [List.length_append, List.length_cons]
                      omega
                    · rw [search, located]
                      dsimp only
                      rw [scanned, dite_eq_left remaining,
                        dite_eq_right progress]
                      simp only [List.length_append, List.length_singleton]
                      omega
                  · rw [search, located]
                    dsimp only
                    rw [scanned, dite_eq_right remaining]
                    simp only [List.length_append, List.length_singleton]
                    omega

theorem search_found_terminal_bounds (oracle : Int → Bool)
    (interval : Interval) (modulus b first hit : Int) (fuel : Nat)
    (found : (search oracle interval modulus b first fuel).answer = some hit) :
    let bands := (search oracle interval modulus b first fuel).bands
    let quotient := first + (bands.length : Int) - 1
    ceilDiv (2 * b + quotient * modulus) interval.2 ≤ hit ∧
      hit ≤ (3 * b - 1 + quotient * modulus) / interval.1 := by
  have shape := (found_properties oracle interval modulus b first hit fuel
    found).1
  have responses := (search_spec oracle interval modulus b first fuel).2.1
  exact singleShape_terminal_bounds
    (search oracle interval modulus b first fuel).bands interval modulus b
    first hit (fun value => oracle value = true) shape responses

theorem search_found_window_bounds (oracle : Int → Bool)
    (interval : Interval) (modulus b first hit : Int) (fuel : Nat)
    (found : (search oracle interval modulus b first fuel).answer = some hit) :
    let result := search oracle interval modulus b first fuel
    let quotient := first + (result.windows : Int) - 1
    ceilDiv (2 * b + quotient * modulus) interval.2 ≤ hit ∧
      hit ≤ (3 * b - 1 + quotient * modulus) / interval.1 := by
  have terminal := search_found_terminal_bounds oracle interval modulus b
    first hit fuel found
  have count := search_windows_eq_bands_length oracle interval modulus b
    first fuel
  simpa only [count] using terminal

theorem search_found_window_budget (oracle : Int → Bool)
    (interval : Interval) (modulus b first hit : Int) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (firstNonnegative : 0 ≤ first)
    (inside : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (found : (search oracle interval modulus b first fuel).answer = some hit) :
    let result := search oracle interval modulus b first fuel
    let quotient := first + (result.windows : Int) - 1
    first ≤ quotient ∧
      quotient < first + ((3 * b).toNat * fuel : Int) ∧
      hit ≤ (3 * b - 1 + quotient * modulus) / interval.1 := by
  have shape := (found_properties oracle interval modulus b first hit fuel
    found).1
  have nonempty :
      (search oracle interval modulus b first fuel).bands ≠ [] := by
    intro empty
    rw [empty] at shape
    exact shape
  have bandsPositive : 0 <
      (search oracle interval modulus b first fuel).bands.length := by
    cases h : (search oracle interval modulus b first fuel).bands with
    | nil => exact False.elim (nonempty h)
    | cons _ _ => simp
  have windowCount := search_windows_eq_bands_length oracle interval modulus b
    first fuel
  have windowsPositive : 0 <
      (search oracle interval modulus b first fuel).windows := by omega
  have geometry := geometry_complete oracle interval modulus b first fuel
    positiveB positiveModulus firstNonnegative inside
  have calls := calls_le oracle interval modulus b first fuel
  have windowFuel :
      (search oracle interval modulus b first fuel).windows ≤
        (3 * b).toNat * fuel :=
    Nat.le_trans geometry.2 (Nat.mul_le_mul_left _ calls)
  have terminal := search_found_window_bounds oracle interval modulus b
    first hit fuel found
  exact ⟨by omega, by omega, terminal.2⟩

/-- A successful single-interval search bounds the actual and adaptive
    refinement work by the final recorded quotient window. -/
theorem search_found_refinement_work_bound (oracle : Int → Bool)
    (interval : Interval) (modulus b first hit : Int) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (firstNonnegative : 0 ≤ first)
    (inside : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (found : (search oracle interval modulus b first fuel).answer = some hit) :
    let result := search oracle interval modulus b first fuel
    let quotient := first + (result.windows : Int) - 1
    let limit :=
      ((3 * b - 1 + quotient * modulus) / interval.1).toNat + 1
    proposalCount [interval] hit modulus b ≤ limit ∧
      (PaddingOracleHostMerge.refine [interval] hit modulus b).length ≤ limit ∧
      (sortMeasured (PaddingOracleHostRefine.rawRefine [interval]
        hit modulus b)).2 ≤ limit * limit ∧
      (PaddingAdaptiveCanonical47.adaptiveCanonicalRefine [interval]
        hit modulus b).length ≤ limit ∧
      adaptiveSortComparisons [interval] (hit % modulus) modulus b ≤
        limit * limit := by
  have positiveModulus : 0 < modulus := by omega
  have window := search_found_window_budget oracle interval modulus b first
    hit fuel positiveB positiveModulus firstNonnegative inside found
  let quotient := first +
    ((search oracle interval modulus b first fuel).windows : Int) - 1
  have qNonnegative : 0 ≤ quotient := by omega
  have productNonnegative : 0 ≤ quotient * modulus :=
    Int.mul_nonneg qNonnegative (by omega)
  have lowerNonnegative :
      0 ≤ ceilDiv (2 * b + quotient * modulus) interval.2 :=
    ceil_nonnegative (2 * b + quotient * modulus) interval.2
      (by omega) (by omega)
  have lowerHit := (search_found_window_bounds oracle interval modulus b
    first hit fuel found).1
  change ceilDiv (2 * b + quotient * modulus) interval.2 ≤ hit at lowerHit
  have hitNonnegative : 0 ≤ hit := by omega
  have limitFromHit : hit.toNat + 1 ≤
      ((3 * b - 1 + quotient * modulus) / interval.1).toNat + 1 := by
    have upperHit := window.2.2
    change hit ≤ (3 * b - 1 + quotient * modulus) / interval.1 at upperHit
    omega
  have listDomain : IntervalDomain b [interval] := by
    intro item member
    have same : item = interval := by simpa using member
    subst item
    exact inside
  have raw := interval_list_proposal_count_bound [interval] b modulus hit
    positiveB threeB listDomain hitNonnegative
  have adaptive := interval_list_adaptive_canonical_count_bound [interval]
    b modulus hit positiveB threeB listDomain hitNonnegative
  have rawCount : proposalCount [interval] hit modulus b ≤
      ((3 * b - 1 + quotient * modulus) / interval.1).toNat + 1 := by
    have one : [interval].length = 1 := rfl
    rw [one, Nat.one_mul] at raw
    exact Nat.le_trans raw limitFromHit
  have adaptiveCount : adaptiveProposalCount [interval]
      (hit % modulus) modulus b ≤
        ((3 * b - 1 + quotient * modulus) / interval.1).toNat + 1 := by
    have one : [interval].length = 1 := rfl
    rw [one, Nat.one_mul] at adaptive
    exact Nat.le_trans adaptive limitFromHit
  have rawStored := refine_length_le [interval] hit modulus b
  have rawSort := refine_sort_comparisons_le [interval] hit modulus b
  have adaptiveStored := adaptiveRefine_length_le [interval]
    (hit % modulus) modulus b
  have adaptiveSort := adaptiveSort_comparisons_le [interval]
    (hit % modulus) modulus b
  have rawSquared := Nat.mul_le_mul rawCount rawCount
  have adaptiveSquared := Nat.mul_le_mul adaptiveCount adaptiveCount
  exact ⟨rawCount, Nat.le_trans rawStored rawCount,
    Nat.le_trans rawSort rawSquared,
    Nat.le_trans adaptiveStored adaptiveCount,
    Nat.le_trans adaptiveSort adaptiveSquared⟩

end Cryptopals.PaddingSingleWindowWork47
