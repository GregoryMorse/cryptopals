import PaddingOracleSourceTrace

set_option autoImplicit false

namespace Cryptopals.PaddingSourceScan
open PaddingOracleSourceTrace

structure Scan where
  answer : Option Int
  calls : Nat
deriving DecidableEq, Repr

/-- Consecutive oracle probes, stopping at the first success or either cap. -/
def scan (oracle : Int → Bool) (first last : Int) : Nat → Scan
  | 0 => ⟨none, 0⟩
  | fuel + 1 =>
      if first > last then ⟨none, 0⟩
      else if oracle first then ⟨some first, 1⟩
      else
        let later := scan oracle (first + 1) last fuel
        ⟨later.answer, later.calls + 1⟩

def Spec (oracle : Int → Bool) (first last : Int) (fuel : Nat) (result : Scan) : Prop :=
  result.calls ≤ fuel ∧
  match result.answer with
  | some hit => first ≤ hit ∧ hit ≤ last ∧ oracle hit = true ∧
      result.calls = (hit - first + 1).toNat ∧
      ∀ value, first ≤ value → value < hit → oracle value = false
  | none => result.calls = min fuel (last - first + 1).toNat ∧
      ∀ value, first ≤ value → value < first + (result.calls : Int) → oracle value = false

theorem scan_spec (oracle : Int → Bool) (first last : Int) (fuel : Nat) :
    Spec oracle first last fuel (scan oracle first last fuel) := by
  induction fuel generalizing first with
  | zero =>
    change 0 ≤ 0 ∧ 0 = min 0 (last - first + 1).toNat ∧
      ∀ value, first ≤ value → value < first + (0 : Int) → oracle value = false
    exact ⟨by omega, by simp, by intro value lower upper; omega⟩
  | succ fuel ih =>
    by_cases empty : first > last
    · rw [scan, ite_eq_left empty]
      change 0 ≤ fuel + 1 ∧ 0 = min (fuel + 1) (last - first + 1).toNat ∧
        ∀ value, first ≤ value → value < first + (0 : Int) → oracle value = false
      refine ⟨by omega, ?_, ?_⟩
      · have zero : (last - first + 1).toNat = 0 := by omega
        simp [zero]
      · intro value lower upper
        omega
    · by_cases accepted : oracle first = true
      · rw [scan, ite_eq_right empty, ite_eq_left accepted]
        change 1 ≤ fuel + 1 ∧ first ≤ first ∧ first ≤ last ∧ oracle first = true ∧
          1 = (first - first + 1).toNat ∧ ∀ value, first ≤ value → value < first → oracle value = false
        exact ⟨by omega, by omega, by omega, accepted, by simp, by intro value lower upper; omega⟩
      · have rejected : oracle first = false := by cases value : oracle first <;> simp_all
        rw [scan, ite_eq_right empty, ite_eq_right accepted]
        dsimp only
        have within := (ih (first + 1)).1
        refine ⟨by change (scan oracle (first + 1) last fuel).calls + 1 ≤ fuel + 1; omega, ?_⟩
        cases next : (scan oracle (first + 1) last fuel).answer with
        | none =>
          have detail := (ih (first + 1)).2
          rw [next] at detail
          change (scan oracle (first + 1) last fuel).calls + 1 = min (fuel + 1) (last - first + 1).toNat ∧
            ∀ value, first ≤ value → value < first + ((scan oracle (first + 1) last fuel).calls + 1 : Int) → oracle value = false
          refine ⟨?_, ?_⟩
          · have lengthStep : (last - first + 1).toNat = (last - (first + 1) + 1).toNat + 1 := by omega
            rw [lengthStep]
            have count := detail.1
            omega
          · intro value lower upper
            by_cases equal : value = first
            · simpa only [equal] using rejected
            · exact detail.2 value (by omega) (by omega)
        | some hit =>
          have detail := (ih (first + 1)).2
          rw [next] at detail
          change first ≤ hit ∧ hit ≤ last ∧ oracle hit = true ∧
            (scan oracle (first + 1) last fuel).calls + 1 = (hit - first + 1).toNat ∧
            ∀ value, first ≤ value → value < hit → oracle value = false
          refine ⟨by omega, detail.2.1, detail.2.2.1, ?_, ?_⟩
          · have count := detail.2.2.2.1
            omega
          · intro value lower upper
            by_cases equal : value = first
            · simpa only [equal] using rejected
            · exact detail.2.2.2.2 value (by omega) upper

theorem calls_le (oracle : Int → Bool) (first last : Int) (fuel : Nat) :
    (scan oracle first last fuel).calls ≤ fuel := (scan_spec oracle first last fuel).1

theorem found_properties (oracle : Int → Bool) (first last hit : Int) (fuel : Nat)
    (found : (scan oracle first last fuel).answer = some hit) :
    first ≤ hit ∧ hit ≤ last ∧ oracle hit = true ∧
      (scan oracle first last fuel).calls = (hit - first + 1).toNat ∧
      ∀ value, first ≤ value → value < hit → oracle value = false := by
  have detail := (scan_spec oracle first last fuel).2
  rwa [found] at detail

theorem absent_properties (oracle : Int → Bool) (first last : Int) (fuel : Nat)
    (absent : (scan oracle first last fuel).answer = none) :
    (scan oracle first last fuel).calls = min fuel (last - first + 1).toNat ∧
      ∀ value, first ≤ value → value < first + ((scan oracle first last fuel).calls : Int) → oracle value = false := by
  have detail := (scan_spec oracle first last fuel).2
  rwa [absent] at detail

theorem nonempty_consumes (oracle : Int → Bool) (first last : Int) (fuel : Nat)
    (nonempty : first ≤ last) (positive : 0 < fuel) : 0 < (scan oracle first last fuel).calls := by
  cases result : (scan oracle first last fuel).answer with
  | none =>
    have count := (absent_properties oracle first last fuel result).1
    have widthPositive : 0 < (last - first + 1).toNat := by omega
    omega
  | some hit =>
    have detail := found_properties oracle first last hit fuel result
    omega

def observedBand (first last : Int) (quotient : Option Int) (result : Scan) : Band :=
  match result.answer with
  | some hit => ⟨first, last, some hit, quotient⟩
  | none => ⟨first, first + (result.calls : Int) - 1, none, quotient⟩

theorem band_responses (oracle : Int → Bool) (first last : Int) (quotient : Option Int) (fuel : Nat) :
    BandResponses (fun value => oracle value = true) (observedBand first last quotient (scan oracle first last fuel)) := by
  cases result : (scan oracle first last fuel).answer with
  | none =>
    have detail := absent_properties oracle first last fuel result
    simp only [observedBand, result]
    change (∀ value, first ≤ value → value ≤ first + ((scan oracle first last fuel).calls : Int) - 1 → ¬oracle value = true) ∧ True
    refine ⟨?_, trivial⟩
    intro value lower upper accepted
    have rejected := detail.2 value lower (by omega)
    rw [rejected] at accepted
    contradiction
  | some hit =>
    have detail := found_properties oracle first last hit fuel result
    simp only [observedBand, result]
    change (∀ value, first ≤ value → value ≤ hit - 1 → ¬oracle value = true) ∧
      first ≤ hit ∧ hit ≤ last ∧ oracle hit = true
    refine ⟨?_, detail.1, detail.2.1, detail.2.2.1⟩
    intro value lower upper accepted
    have rejected := detail.2.2.2.2 value lower (by omega)
    rw [rejected] at accepted
    contradiction

theorem band_query_count (oracle : Int → Bool) (first last : Int) (quotient : Option Int) (fuel : Nat) :
    bandQueries (observedBand first last quotient (scan oracle first last fuel)) =
      (scan oracle first last fuel).calls := by
  cases result : (scan oracle first last fuel).answer with
  | none =>
    simp only [observedBand, result]
    change (first + ((scan oracle first last fuel).calls : Int) - 1 - first + 1).toNat + 0 =
      (scan oracle first last fuel).calls
    omega
  | some hit =>
    have detail := found_properties oracle first last hit fuel result
    simp only [observedBand, result]
    change (hit - 1 - first + 1).toNat + 1 = (scan oracle first last fuel).calls
    omega

theorem full_rejection_band (oracle : Int → Bool) (first last : Int) (quotient : Option Int) (fuel : Nat)
    (absent : (scan oracle first last fuel).answer = none)
    (notExhausted : (scan oracle first last fuel).calls < fuel) (nonempty : first ≤ last) :
    observedBand first last quotient (scan oracle first last fuel) = ⟨first, last, none, quotient⟩ := by
  have detail := absent_properties oracle first last fuel absent
  have count : (scan oracle first last fuel).calls = (last - first + 1).toNat := by omega
  simp only [observedBand, absent]
  congr 1
  omega

end Cryptopals.PaddingSourceScan
