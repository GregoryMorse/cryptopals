import PaddingSourceController
import PaddingSourceSingle
import Lean.Elab.Tactic.Omega
import Mathlib.Tactic.Ring

set_option autoImplicit false
set_option maxRecDepth 10000

namespace Cryptopals.PaddingSingleStartSkip47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController
open PaddingSourceSeek

theorem ceil_div_mono (lower upper denominator : Int)
    (positive : 0 < denominator) (ordered : lower ≤ upper) :
    ceilDiv lower denominator ≤ ceilDiv upper denominator := by
  apply (ceiling_division lower denominator (ceilDiv upper denominator)
    positive).mpr
  have bound := (ceiling_division upper denominator
    (ceilDiv upper denominator) positive).mp (le_refl _)
  omega

/-- The first quotient window is a hard lower bound on every selected hit.
This does not say that accepted multipliers before the window are visited. -/
theorem single_shape_hit_ge_first_window
    (accepts : Int → Prop) (interval : Interval)
    (modulus b first hit : Int) (bands : List Band)
    (positiveModulus : 0 < modulus) (positiveUpper : 0 < interval.2)
    (shape : SingleShape modulus b interval first hit bands)
    (responses : ∀ band ∈ bands, BandResponses accepts band) :
    ceilDiv (2 * b + first * modulus) interval.2 ≤ hit := by
  induction bands generalizing first with
  | nil => cases shape
  | cons band rest ih =>
      change band.quotient = some first ∧
        band.first = ceilDiv (2 * b + first * modulus) interval.2 ∧
        band.last = (3 * b - 1 + first * modulus) / interval.1 ∧
        (match band.accepted with
          | none => SingleShape modulus b interval (first + 1) hit rest
          | some value => value = hit ∧ rest = []) at shape
      obtain ⟨_, firstEqual, _, continuation⟩ := shape
      cases accepted : band.accepted with
      | none =>
          have tailShape : SingleShape modulus b interval (first + 1) hit rest := by
            simpa only [accepted] using continuation
          have tailResponses : ∀ item ∈ rest, BandResponses accepts item := by
            intro item member
            exact responses item (List.mem_cons_of_mem _ member)
          have later := ih (first + 1) tailShape tailResponses
          have monotone := ceil_div_mono
            (2 * b + first * modulus)
            (2 * b + (first + 1) * modulus) interval.2 positiveUpper
            (by
              have distribute : (first + 1) * modulus =
                  first * modulus + modulus := by ring
              rw [distribute]
              omega)
          exact monotone.trans later
      | some value =>
          simp only [accepted] at continuation
          have equal : value = hit := by
            exact continuation.1
          have response := (responses band (by simp)).2
          simp only [accepted] at response
          have lower : band.first ≤ value := by
            exact response.1
          rw [firstEqual] at lower
          omega

theorem single_search_hit_ge_first_window
    (oracle : Int → Bool) (interval : Interval)
    (modulus b first hit : Int) (fuel : Nat)
    (positiveModulus : 0 < modulus) (positiveUpper : 0 < interval.2)
    (found : (PaddingSourceSingle.search oracle interval modulus b first fuel).answer =
      some hit) :
    ceilDiv (2 * b + first * modulus) interval.2 ≤ hit := by
  have shape := (PaddingSourceSingle.found_properties oracle interval modulus b
    first hit fuel found).1
  have responses := (PaddingSourceSingle.search_spec oracle interval modulus b
    first fuel).2.1
  exact single_shape_hit_ge_first_window
    (fun multiplier => oracle multiplier = true) interval modulus b first hit
    _ positiveModulus positiveUpper shape responses

/-- A history-consistent family with a full candidate interval and a
positive previously accepted multiplier congruent to one modulo 58. -/
def historicalState (t : Nat) : State :=
  {initialState 8 0 with
    intervals := [(16, 23)]
    previous := some (58 * Int.ofNat t + 1)}

theorem state_domain (t : Nat) : StateDomain 8 (historicalState t) := by
  constructor
  · intro interval member
    change interval ∈ ([(16, 23)] : List Interval) at member
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    subst interval
    decide
  · intro previous equal
    change some (58 * Int.ofNat t + 1) = some previous at equal
    have same := Option.some.inj equal
    have tNonnegative : 0 ≤ Int.ofNat t := Int.natCast_nonneg t
    omega

/-- This is an exact one-query history state, not merely a state with valid
interval endpoints. Every candidate in the full interval accepted the
previous multiplier, which is one modulo the modulus. -/
theorem state_represents_one_query (t : Nat) :
    Represents (historicalState t).intervals
      [58 * Int.ofNat t + 1] 58 8 := by
  intro message range
  have expand : message * (58 * Int.ofNat t + 1) =
      58 * (message * Int.ofNat t) + message := by ring
  have residue : (message * (58 * Int.ofNat t + 1)) % 58 = message := by
    rw [expand]
    omega
  have identity : message % 58 = message := by omega
  have acceptedPrevious :
      PrefixAccepted (message * (58 * Int.ofNat t + 1)) 58 8 ↔
        PrefixAccepted message 58 8 := by
    simp only [PrefixAccepted, residue, identity]
  have matchesPrevious :
      Matches [58 * Int.ofNat t + 1] message 58 8 ↔
        PrefixAccepted message 58 8 := by
    simp only [Matches, List.mem_singleton, forall_eq]
    exact acceptedPrevious
  change ContainsAny [(16, 23)] message ↔
    PrefixAccepted message 58 8 ∧
      Matches [58 * Int.ofNat t + 1] message 58 8
  rw [matchesPrevious]
  simp only [and_self]
  simp only [ContainsAny, List.mem_singleton, exists_eq_left, Contains,
    PrefixAccepted, identity]
  omega

theorem start_quotient (t : Nat) :
    ceilDiv (2 * (23 * (58 * Int.ofNat t + 1) - 16)) 58 =
      46 * Int.ofNat t + 1 := by
  have expand : 2 * (23 * (58 * Int.ofNat t + 1) - 16) =
      58 * (46 * Int.ofNat t) + 14 := by ring
  rw [expand]
  unfold ceilDiv
  omega

theorem first_window_lower (t : Nat) :
    (window (16, 23) 58 8 (46 * Int.ofNat t + 1)).first =
      116 * Int.ofNat t + 4 := by
  have expand : 2 * 8 + (46 * Int.ofNat t + 1) * 58 =
      23 * (116 * Int.ofNat t + 3) + 5 := by ring
  simp only [window]
  rw [expand]
  unfold ceilDiv
  omega

theorem witness_accepted (t : Nat) :
    PrefixAccepted (16 * (58 * Int.ofNat t + 5)) 58 8 := by
  have expand : 16 * (58 * Int.ofNat t + 5) =
      58 * (16 * Int.ofNat t + 1) + 22 := by ring
  rw [expand]
  unfold PrefixAccepted
  omega

theorem witness_before_first_window (t : Nat) (positive : 0 < t) :
    58 * Int.ofNat t + 5 <
      (window (16, 23) 58 8 (46 * Int.ofNat t + 1)).first := by
  rw [first_window_lower]
  have tPositive : 0 < Int.ofNat t := Int.natCast_pos.mpr positive
  omega

theorem historical_choose_eq_search (oracle : Int → Bool)
    (t fuel : Nat) :
    (choose oracle 58 8 (historicalState t) fuel).answer =
      (PaddingSourceSingle.search oracle (16, 23) 58 8
        (46 * Int.ofNat t + 1) fuel).answer := by
  change (PaddingSourceSingle.search oracle (16, 23) 58 8
    (ceilDiv (2 * (23 * (58 * Int.ofNat t + 1) - 16)) 58) fuel).answer = _
  rw [start_quotient]

/-- For every positive family index, any selected hit is after a known
accepted witness that lies beyond the previous multiplier. The gap grows
linearly with the index; a one-period witness alone cannot prove visitation. -/
theorem chosen_hit_skips_witness
    (oracle : Int → Bool) (t fuel : Nat) (hit : Int)
    (positive : 0 < t)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (16 * multiplier) 58 8)
    (found : (choose oracle 58 8 (historicalState t) fuel).answer = some hit) :
    oracle (58 * Int.ofNat t + 5) = true ∧
      58 * Int.ofNat t + 5 < hit := by
  have searchFound :
      (PaddingSourceSingle.search oracle (16, 23) 58 8
        (46 * Int.ofNat t + 1) fuel).answer = some hit := by
    simpa only [historical_choose_eq_search] using found
  have lower := single_search_hit_ge_first_window oracle (16, 23)
    58 8 (46 * Int.ofNat t + 1) hit fuel (by decide) (by decide) searchFound
  change (window (16, 23) 58 8 (46 * Int.ofNat t + 1)).first ≤ hit at lower
  rw [first_window_lower] at lower
  have tPositive : 0 < Int.ofNat t := Int.natCast_pos.mpr positive
  exact ⟨(honest _).mpr (witness_accepted t), by omega⟩

def fixtureOracle (multiplier : Int) : Bool :=
  let residue := (16 * multiplier) % 58
  decide (16 ≤ residue) && decide (residue < 24)

theorem fixture_oracle_exact (multiplier : Int) :
    fixtureOracle multiplier = true ↔ PrefixAccepted (16 * multiplier) 58 8 := by
  simp [fixtureOracle, PrefixAccepted, Bool.and_eq_true]

theorem first_window_contains_second (t : Nat) :
    116 * Int.ofNat t + 5 ≤
      (window (16, 23) 58 8 (46 * Int.ofNat t + 1)).last := by
  have tNonnegative : 0 ≤ Int.ofNat t := Int.natCast_nonneg t
  have expand : 3 * 8 - 1 + (46 * Int.ofNat t + 1) * 58 =
      2668 * Int.ofNat t + 81 := by ring
  simp only [window]
  rw [expand]
  omega

theorem first_probe_rejected (t : Nat) :
    fixtureOracle (116 * Int.ofNat t + 4) = false := by
  have expand : 16 * (116 * Int.ofNat t + 4) =
      58 * (32 * Int.ofNat t + 1) + 6 := by ring
  have residue : (16 * (116 * Int.ofNat t + 4)) % 58 = 6 := by
    rw [expand]
    omega
  unfold fixtureOracle
  dsimp only
  rw [residue]
  decide

theorem second_probe_accepted (t : Nat) :
    fixtureOracle (116 * Int.ofNat t + 5) = true := by
  have expand : 16 * (116 * Int.ofNat t + 5) =
      58 * (32 * Int.ofNat t + 1) + 22 := by ring
  have residue : (16 * (116 * Int.ofNat t + 5)) % 58 = 22 := by
    rw [expand]
    omega
  unfold fixtureOracle
  dsimp only
  rw [residue]
  decide

/-- The first nonempty quotient window starts at `116t+4`; the first probe
fails and the second succeeds, so two calls are enough for every index. -/
theorem family_search_hit (t : Nat) :
    (PaddingSourceSingle.search fixtureOracle (16, 23) 58 8
      (46 * Int.ofNat t + 1) 2).answer =
        some (116 * Int.ofNat t + 5) := by
  let quotient := 46 * Int.ofNat t + 1
  let current := window (16, 23) 58 8 quotient
  have first : current.first = 116 * Int.ofNat t + 4 := first_window_lower t
  have last : 116 * Int.ofNat t + 5 ≤ current.last :=
    first_window_contains_second t
  have nonempty : current.first ≤ current.last := by omega
  have located : (seek (16, 23) 58 8 quotient (3 * (8 : Int)).toNat).answer =
      some quotient := by
    change (seek (16, 23) 58 8 quotient 24).answer = some quotient
    dsimp only [current] at nonempty
    simp [seek, nonempty]
  have scanned :
      (PaddingSourceScan.scan fixtureOracle current.first current.last 2).answer =
        some (116 * Int.ofNat t + 5) := by
    rw [first]
    have firstIn : ¬(current.last < 116 * Int.ofNat t + 4) := by omega
    have secondIn : ¬(current.last < 116 * Int.ofNat t + 4 + 1) := by omega
    rw [PaddingSourceScan.scan]
    simp only [firstIn, ↓reduceIte, first_probe_rejected t,
      Bool.false_eq_true]
    rw [PaddingSourceScan.scan]
    simp only [secondIn, ↓reduceIte]
    have secondEq : 116 * Int.ofNat t + 4 + 1 =
        116 * Int.ofNat t + 5 := by omega
    rw [secondEq, second_probe_accepted t]
    rfl
  dsimp only [quotient] at located
  dsimp only [current, quotient] at scanned
  rw [PaddingSourceSingle.search]
  dsimp only
  rw [located]
  dsimp only
  rw [scanned]

theorem family_choose_hit (t : Nat) :
    (choose fixtureOracle 58 8 (historicalState t) 2).answer =
      some (116 * Int.ofNat t + 5) := by
  rw [historical_choose_eq_search]
  exact family_search_hit t

/-- The full history invariant and an honest response law coexist with an
arbitrarily large gap from an accepted query to the selected query. -/
theorem unbounded_accepted_skip (t : Nat) (positive : 0 < t) :
    StateDomain 8 (historicalState t) ∧
      Represents (historicalState t).intervals
        [58 * Int.ofNat t + 1] 58 8 ∧
      fixtureOracle (58 * Int.ofNat t + 5) = true ∧
      (choose fixtureOracle 58 8 (historicalState t) 2).answer =
        some (116 * Int.ofNat t + 5) ∧
      58 * Int.ofNat t + 5 < 116 * Int.ofNat t + 5 ∧
      (116 * Int.ofNat t + 5) - (58 * Int.ofNat t + 5) =
        58 * Int.ofNat t := by
  have witness : fixtureOracle (58 * Int.ofNat t + 5) = true :=
    (fixture_oracle_exact _).mpr (witness_accepted t)
  have tPositive : 0 < Int.ofNat t := Int.natCast_pos.mpr positive
  exact ⟨state_domain t, state_represents_one_query t, witness,
    family_choose_hit t, by omega, by omega⟩

theorem arbitrarily_large_history_consistent_skip (threshold : Nat) :
    ∃ t : Nat, 0 < t ∧
      StateDomain 8 (historicalState t) ∧
      Represents (historicalState t).intervals
        [58 * Int.ofNat t + 1] 58 8 ∧
      fixtureOracle (58 * Int.ofNat t + 5) = true ∧
      (choose fixtureOracle 58 8 (historicalState t) 2).answer =
        some (116 * Int.ofNat t + 5) ∧
      (threshold : Int) ≤
        (116 * Int.ofNat t + 5) - (58 * Int.ofNat t + 5) := by
  let t := threshold + 1
  have positive : 0 < t := by omega
  obtain ⟨domain, represents, accepted, selected, _, gap⟩ :=
    unbounded_accepted_skip t positive
  refine ⟨t, positive, domain, represents, accepted, selected, ?_⟩
  rw [gap]
  have thresholdNonnegative : 0 ≤ Int.ofNat threshold :=
    Int.natCast_nonneg threshold
  have castT : Int.ofNat t = Int.ofNat threshold + 1 := by
    simp [t]
  have castThreshold : (threshold : Int) = Int.ofNat threshold := rfl
  omega

theorem fixture_hit :
    (choose fixtureOracle 58 8 (historicalState 1) 2000).answer =
      some 121 := by
  decide +kernel

theorem concrete_skipped_accepted_witness :
    StateDomain 8 (historicalState 1) ∧
      fixtureOracle 63 = true ∧
      (choose fixtureOracle 58 8 (historicalState 1) 2000).answer =
        some 121 ∧
      59 < 63 ∧ 63 < 121 := by
  exact ⟨state_domain 1, by decide, fixture_hit, by decide, by decide⟩

end Cryptopals.PaddingSingleStartSkip47
