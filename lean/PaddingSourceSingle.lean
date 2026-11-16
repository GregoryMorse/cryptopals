import PaddingSourceSeek

set_option autoImplicit false

namespace Cryptopals.PaddingSourceSingle
open PaddingIntervals PaddingOracleSourceTrace PaddingSourceScan PaddingSourceSeek

structure Search where
  answer : Option Int
  bands : List Band
  calls : Nat
  windows : Nat
  geometryExhausted : Bool
deriving DecidableEq, Repr

/-- Consecutive quotient windows with one shared oracle-call budget.
    Empty windows cost computation, never an oracle query. An unsuccessful
    final band records exactly its queried prefix, including at the cutoff. -/
def search (oracle : Int → Bool) (interval : Interval) (modulus b first : Int)
    (fuel : Nat) : Search :=
  match fuel with
  | 0 => ⟨none, [], 0, 0, false⟩
  | budget + 1 =>
      let located := seek interval modulus b first (3 * b).toNat
      match located.answer with
      | none => ⟨none, located.skipped, 0, located.windows, true⟩
      | some quotient =>
          let current := window interval modulus b quotient
          let scanned := scan oracle current.first current.last (budget + 1)
          let observed := observedBand current.first current.last (some quotient) scanned
          match scanned.answer with
          | some hit => ⟨some hit, located.skipped ++ [observed], scanned.calls,
              located.windows, false⟩
          | none =>
              if _remaining : scanned.calls < budget + 1 then
                if _progress : 0 < scanned.calls then
                  let later := search oracle interval modulus b (quotient + 1)
                    (budget + 1 - scanned.calls)
                  ⟨later.answer, located.skipped ++ observed :: later.bands,
                    scanned.calls + later.calls, located.windows + later.windows,
                    later.geometryExhausted⟩
                else ⟨none, located.skipped ++ [observed], scanned.calls,
                    located.windows, true⟩
              else ⟨none, located.skipped ++ [observed], scanned.calls,
                  located.windows, false⟩
termination_by fuel
decreasing_by
  dsimp [scanned, current] at _progress
  omega

def Spec (oracle : Int → Bool) (interval : Interval) (modulus b first : Int)
    (fuel : Nat) (result : Search) : Prop :=
  result.calls ≤ fuel ∧
  (∀ band ∈ result.bands, BandResponses (fun value => oracle value = true) band) ∧
  (result.bands.map bandQueries).sum = result.calls ∧
  (∀ hit, result.answer = some hit →
    SingleShape modulus b interval first hit result.bands ∧ oracle hit = true ∧ 0 < result.calls)

theorem responses_append (oracle : Int → Bool) (left right : List Band)
    (leftValid : ∀ band ∈ left, BandResponses (fun value => oracle value = true) band)
    (rightValid : ∀ band ∈ right, BandResponses (fun value => oracle value = true) band) :
    ∀ band ∈ left ++ right, BandResponses (fun value => oracle value = true) band := by
  intro band member
  rcases List.mem_append.mp member with first | second
  · exact leftValid band first
  · exact rightValid band second

theorem successful_band_shape (oracle : Int → Bool) (interval : Interval)
    (modulus b quotient hit : Int) (fuel : Nat)
    (found : (scan oracle (window interval modulus b quotient).first
      (window interval modulus b quotient).last fuel).answer = some hit) :
    SingleShape modulus b interval quotient hit
      [observedBand (window interval modulus b quotient).first
        (window interval modulus b quotient).last (some quotient)
        (scan oracle (window interval modulus b quotient).first
          (window interval modulus b quotient).last fuel)] := by
  simp only [observedBand, found]
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

theorem search_spec (oracle : Int → Bool) (interval : Interval)
    (modulus b first : Int) (fuel : Nat) :
    Spec oracle interval modulus b first fuel (search oracle interval modulus b first fuel) := by
  induction fuel using Nat.strongRecOn generalizing first with
  | ind fuel ih =>
    cases fuel with
    | zero =>
      rw [search]
      refine ⟨Nat.le_refl _, ?_, rfl, ?_⟩
      · intro band member
        cases member
      · intro hit found
        cases found
    | succ budget =>
      have skippedValid := skipped_responses (fun value => oracle value = true)
        interval modulus b first (3 * b).toNat
      have skippedCount := skipped_query_count interval modulus b first (3 * b).toNat
      cases located : (seek interval modulus b first (3 * b).toNat).answer with
      | none =>
        rw [search, located]
        dsimp only [Spec]
        refine ⟨by omega, skippedValid, skippedCount, ?_⟩
        intro hit found
        cases found
      | some quotient =>
        have shape := found_shape interval modulus b first quotient (3 * b).toNat located
        have validBand := band_responses oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (some quotient) (budget + 1)
        have bandCount := band_query_count oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (some quotient) (budget + 1)
        have within := calls_le oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1)
        have consumes := nonempty_consumes oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1) shape.2.1 (by omega)
        cases scanned : (scan oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1)).answer with
        | some hit =>
          rw [search, located]
          change Spec oracle interval modulus b first (budget + 1)
            (match (scan oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1)).answer with
            | some value => _
            | none => _)
          rw [scanned]
          refine ⟨within, ?_, ?_, ?_⟩
          · apply responses_append oracle _ _ skippedValid
            intro band member
            have same : band = observedBand (window interval modulus b quotient).first (window interval modulus b quotient).last (some quotient)
                (scan oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1)) := by simpa using member
            subst band
            exact validBand
          · simp only [List.map_append, List.sum_append, List.map_cons, List.sum_cons,
              List.map_nil, List.sum_nil, Nat.add_zero, skippedCount, Nat.zero_add]
            exact bandCount
          · intro value found
            have same : hit = value := Option.some.inj found
            subst value
            exact ⟨chain_append_shape interval modulus b first quotient hit _ _ shape.1
              (successful_band_shape oracle interval modulus b quotient hit (budget + 1) scanned),
              (found_properties oracle (window interval modulus b quotient).first (window interval modulus b quotient).last hit (budget + 1) scanned).2.2.1,
              consumes⟩
        | none =>
          by_cases remaining : (scan oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1)).calls < budget + 1
          · have later := ih (budget + 1 - (scan oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1)).calls)
              (by omega) (quotient + 1)
            rw [search, located]
            change Spec oracle interval modulus b first (budget + 1)
              (match (scan oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1)).answer with
              | some value => _
              | none => _)
            rw [scanned, dite_eq_left remaining, dite_eq_left consumes]
            refine ⟨by have count := later.1; change _ + _ ≤ _; omega, ?_, ?_, ?_⟩
            · apply responses_append oracle _ _ skippedValid
              intro band member
              rcases List.mem_cons.mp member with same | tail
              · subst band; exact validBand
              · exact later.2.1 band tail
            · simp only [List.map_append, List.sum_append, List.map_cons, List.sum_cons,
                skippedCount, Nat.zero_add]
              rw [bandCount, later.2.2.1]
            · intro hit found
              have accepted := later.2.2.2 hit found
              have full := full_rejection_band oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (some quotient)
                (budget + 1) scanned remaining shape.2.1
              refine ⟨chain_append_shape interval modulus b first quotient hit _ _ shape.1 ?_,
                accepted.2.1, by have count := accepted.2.2; change 0 < _ + _; omega⟩
              rw [full]
              exact ⟨rfl, rfl, rfl, accepted.1⟩
          · rw [search, located]
            change Spec oracle interval modulus b first (budget + 1)
              (match (scan oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1)).answer with
              | some value => _
              | none => _)
            rw [scanned, dite_eq_right remaining]
            refine ⟨within, ?_, ?_, by intro hit found; cases found⟩
            · apply responses_append oracle _ _ skippedValid
              intro band member
              have same : band = observedBand (window interval modulus b quotient).first (window interval modulus b quotient).last (some quotient)
                  (scan oracle (window interval modulus b quotient).first (window interval modulus b quotient).last (budget + 1)) := by simpa using member
              subst band
              exact validBand
            · simp only [List.map_append, List.sum_append, List.map_cons, List.sum_cons,
                List.map_nil, List.sum_nil, Nat.add_zero, skippedCount, Nat.zero_add]
              exact bandCount

theorem calls_le (oracle : Int → Bool) (interval : Interval)
    (modulus b first : Int) (fuel : Nat) :
    (search oracle interval modulus b first fuel).calls ≤ fuel :=
  (search_spec oracle interval modulus b first fuel).1

theorem band_responses (oracle : Int → Bool) (interval : Interval)
    (modulus b first : Int) (fuel : Nat) :
    ∀ band ∈ (search oracle interval modulus b first fuel).bands,
      BandResponses (fun value => oracle value = true) band :=
  (search_spec oracle interval modulus b first fuel).2.1

theorem query_count (oracle : Int → Bool) (interval : Interval)
    (modulus b first : Int) (fuel : Nat) :
    ((search oracle interval modulus b first fuel).bands.map bandQueries).sum =
      (search oracle interval modulus b first fuel).calls :=
  (search_spec oracle interval modulus b first fuel).2.2.1

theorem found_properties (oracle : Int → Bool) (interval : Interval)
    (modulus b first hit : Int) (fuel : Nat)
    (found : (search oracle interval modulus b first fuel).answer = some hit) :
    SingleShape modulus b interval first hit
        (search oracle interval modulus b first fuel).bands ∧
      oracle hit = true ∧ 0 < (search oracle interval modulus b first fuel).calls :=
  (search_spec oracle interval modulus b first fuel).2.2.2 hit found

/-- Empty-window fuel cannot fail on an admitted interval. All examined
    windows, including skipped ones, cost at most 3B per actual oracle call.
    This does not assert acceptance or singleton convergence. -/
theorem geometry_complete (oracle : Int → Bool) (interval : Interval)
    (modulus b first : Int) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus) (firstNonnegative : 0 ≤ first)
    (inside : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧ interval.2 < 3 * b) :
    (search oracle interval modulus b first fuel).geometryExhausted = false ∧
      (search oracle interval modulus b first fuel).windows ≤
        (3 * b).toNat * (search oracle interval modulus b first fuel).calls := by
  induction fuel using Nat.strongRecOn generalizing first with
  | ind fuel ih =>
    cases fuel with
    | zero => rw [search]; exact ⟨rfl, by simp⟩
    | succ budget =>
      have locatedSome := bounded_seek_complete interval modulus b first
        positiveB firstNonnegative positiveModulus inside
      cases located : (seek interval modulus b first (3 * b).toNat).answer with
      | none => exact False.elim (locatedSome located)
      | some quotient =>
        have shape := found_shape interval modulus b first quotient (3 * b).toNat located
        have displacement := chain_length interval modulus b first quotient _ shape.1
        have consumes := nonempty_consumes oracle
          (window interval modulus b quotient).first (window interval modulus b quotient).last
          (budget + 1) shape.2.1 (by omega)
        have currentCost : (seek interval modulus b first (3 * b).toNat).windows ≤
            (3 * b).toNat * (scan oracle (window interval modulus b quotient).first
              (window interval modulus b quotient).last (budget + 1)).calls := by
          apply Nat.le_trans (windows_le interval modulus b first (3 * b).toNat)
          simpa only [Nat.mul_one] using Nat.mul_le_mul_left (3 * b).toNat
            (show 1 ≤ (scan oracle (window interval modulus b quotient).first
              (window interval modulus b quotient).last (budget + 1)).calls by omega)
        cases scanned : (scan oracle (window interval modulus b quotient).first
            (window interval modulus b quotient).last (budget + 1)).answer with
        | some hit =>
          rw [search, located]
          dsimp only
          rw [scanned]
          exact ⟨rfl, currentCost⟩
        | none =>
          by_cases remaining : (scan oracle (window interval modulus b quotient).first
              (window interval modulus b quotient).last (budget + 1)).calls < budget + 1
          · have later := ih (budget + 1 - (scan oracle (window interval modulus b quotient).first
                (window interval modulus b quotient).last (budget + 1)).calls)
              (by omega) (quotient + 1) (by omega)
            rw [search, located]
            dsimp only
            rw [scanned, dite_eq_left remaining, dite_eq_left consumes]
            refine ⟨later.1, ?_⟩
            change _ + _ ≤ (3 * b).toNat * (_ + _)
            simpa only [Nat.mul_add] using Nat.add_le_add currentCost later.2
          · rw [search, located]
            dsimp only
            rw [scanned, dite_eq_right remaining]
            exact ⟨rfl, currentCost⟩

theorem absent_or_geometry (oracle : Int → Bool) (interval : Interval)
    (modulus b first : Int) (fuel : Nat)
    (absent : (search oracle interval modulus b first fuel).answer = none) :
    (search oracle interval modulus b first fuel).calls = fuel ∨
      (search oracle interval modulus b first fuel).geometryExhausted = true := by
  induction fuel using Nat.strongRecOn generalizing first with
  | ind fuel ih =>
    cases fuel with
    | zero => rw [search]; exact Or.inl rfl
    | succ budget =>
      cases located : (seek interval modulus b first (3 * b).toNat).answer with
      | none =>
        rw [search, located]
        exact Or.inr rfl
      | some quotient =>
        have shape := found_shape interval modulus b first quotient (3 * b).toNat located
        have consumes := nonempty_consumes oracle (window interval modulus b quotient).first
          (window interval modulus b quotient).last (budget + 1) shape.2.1 (by omega)
        have within := PaddingSourceScan.calls_le oracle (window interval modulus b quotient).first
          (window interval modulus b quotient).last (budget + 1)
        cases scanned : (scan oracle (window interval modulus b quotient).first
            (window interval modulus b quotient).last (budget + 1)).answer with
        | some hit =>
          simp only [search, located, scanned, reduceCtorEq] at absent
        | none =>
          by_cases remaining : (scan oracle (window interval modulus b quotient).first
              (window interval modulus b quotient).last (budget + 1)).calls < budget + 1
          · rw [search, located] at absent ⊢
            dsimp only at absent ⊢
            rw [scanned, dite_eq_left remaining, dite_eq_left consumes] at absent ⊢
            have later := ih
              (budget + 1 - (scan oracle (window interval modulus b quotient).first
                (window interval modulus b quotient).last (budget + 1)).calls)
              (by omega) (quotient + 1) absent
            rcases later with count | geometry
            · left
              change (scan oracle (window interval modulus b quotient).first
                (window interval modulus b quotient).last (budget + 1)).calls + _ = budget + 1
              omega
            · exact Or.inr geometry
          · rw [search, located]
            dsimp only
            rw [scanned, dite_eq_right remaining]
            left
            change (scan oracle (window interval modulus b quotient).first
              (window interval modulus b quotient).last (budget + 1)).calls = budget + 1
            omega

end Cryptopals.PaddingSourceSingle
