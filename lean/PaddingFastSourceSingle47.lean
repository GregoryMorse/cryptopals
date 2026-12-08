import PaddingFastQuotientSourceBudget47
import PaddingSourceSingle

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingFastSourceSingle47

open Cryptopals.PaddingSourceSeek
open Cryptopals.PaddingSourceScan
open Cryptopals.PaddingSourceSingle
open Cryptopals.PaddingFastQuotientDepth47
open Cryptopals.PaddingFastQuotientSourceBudget47

/-- Compact single-interval result: empty quotient windows are not materialized. -/
structure Compact where
  answer : Option Int
  calls : Nat
  rangeCounts : Nat
deriving DecidableEq, Repr

/-- The source controller's one-interval scan with its exact Euclidean quotient
    bisection in place of the sequential, transcript-building `seek`. -/
def compactSearch (oracle : Int → Bool) (lower upper modulus b first : Nat)
    (fuel : Nat) : Compact :=
  match fuel with
  | 0 => ⟨none, 0, 0⟩
  | fuel + 1 =>
      let located := findFirstWithCalls lower upper modulus b first (first + 3 * b)
      let current := window ((lower : Int), (upper : Int)) (modulus : Int)
        (b : Int) (located.1 : Int)
      let scanned := scan oracle current.first current.last (fuel + 1)
      match scanned.answer with
      | some hit => ⟨some hit, scanned.calls, located.2⟩
      | none =>
          if _remaining : scanned.calls < fuel + 1 then
            if _progress : 0 < scanned.calls then
              let later := compactSearch oracle lower upper modulus b
                (located.1 + 1) (fuel + 1 - scanned.calls)
              ⟨later.answer, scanned.calls + later.calls,
                located.2 + later.rangeCounts⟩
            else ⟨none, scanned.calls, located.2⟩
          else ⟨none, scanned.calls, located.2⟩
termination_by fuel
decreasing_by
  dsimp [scanned, current, located] at *
  omega

/-- On every valid interval and positive modulus, the compact search returns
    the same answer and oracle-call count as the source search. The difference
    is the unobserved, empty-window transcript. -/
theorem compact_answer_calls_eq_source (oracle : Int → Bool)
    (lower upper modulus b first fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    (compactSearch oracle lower upper modulus b first fuel).answer =
      (search oracle ((lower : Int), (upper : Int)) (modulus : Int)
        (b : Int) (first : Int) fuel).answer ∧
    (compactSearch oracle lower upper modulus b first fuel).calls =
      (search oracle ((lower : Int), (upper : Int)) (modulus : Int)
        (b : Int) (first : Int) fuel).calls := by
  induction fuel using Nat.strongRecOn generalizing first with
  | ind fuel ih =>
    cases fuel with
    | zero =>
      rw [compactSearch, search]
      exact ⟨rfl, rfl⟩
    | succ budget =>
      let located := findFirstWithCalls lower upper modulus b first (first + 3 * b)
      let quotient := (located.1 : Int)
      have sourceLocated := (source_seek_logarithmic_count_calls
        lower upper modulus b first positiveB positiveModulus domain).1
      change (seek ((lower : Int), (upper : Int)) (modulus : Int)
        (b : Int) (first : Int) (3 * (b : Int)).toNat).answer =
          some quotient at sourceLocated
      let current := window ((lower : Int), (upper : Int)) (modulus : Int)
        (b : Int) quotient
      let scanned := scan oracle current.first current.last (budget + 1)
      cases scanResult : scanned.answer with
      | some hit =>
        rw [compactSearch, search, sourceLocated]
        dsimp only [Compact.answer, Compact.calls, Search.answer, Search.calls]
        rw [scanResult]
        exact ⟨rfl, rfl⟩
      | none =>
        by_cases remaining : scanned.calls < budget + 1
        · by_cases progress : 0 < scanned.calls
          · have later := ih (budget + 1 - scanned.calls) (by omega)
              (located.1 + 1)
            rw [compactSearch, search, sourceLocated]
            dsimp only [located, quotient, current, scanned] at *
            simp_all [Nat.cast_add]
          · rw [compactSearch, search, sourceLocated]
            dsimp only [located, quotient, current, scanned] at *
            simp_all
        · rw [compactSearch, search, sourceLocated]
          dsimp only [located, quotient, current, scanned] at *
          simp only [scanResult, dite_eq_right remaining]
          exact ⟨True.intro, True.intro⟩

/-- Each nonempty window consumes at least one oracle call. Thus the compact
    route's exact Euclidean range counts grow at most linearly with the
    caller's oracle budget and logarithmically with the quotient radius. -/
theorem compact_range_counts_le (oracle : Int → Bool)
    (lower upper modulus b first fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    (compactSearch oracle lower upper modulus b first fuel).rangeCounts ≤
      fuel * ((3 * b).size + 1) := by
  induction fuel using Nat.strongRecOn generalizing first with
  | ind fuel ih =>
    cases fuel with
    | zero => rw [compactSearch]; simp
    | succ budget =>
      let located := findFirstWithCalls lower upper modulus b first (first + 3 * b)
      let quotient := (located.1 : Int)
      let current := window ((lower : Int), (upper : Int)) (modulus : Int)
        (b : Int) quotient
      let scanned := scan oracle current.first current.last (budget + 1)
      have source := source_seek_logarithmic_count_calls lower upper modulus b
        first positiveB positiveModulus domain
      have countBound : located.2 ≤ (3 * b).size + 1 := source.2
      have sourceFound := source.1
      change (seek ((lower : Int), (upper : Int)) (modulus : Int)
        (b : Int) (first : Int) (3 * (b : Int)).toNat).answer =
          some quotient at sourceFound
      have nonempty : current.first ≤ current.last :=
        (found_shape ((lower : Int), (upper : Int)) (modulus : Int)
          (b : Int) (first : Int) quotient (3 * (b : Int)).toNat
          sourceFound).2.1
      have consumes : 0 < scanned.calls :=
        nonempty_consumes oracle current.first current.last (budget + 1)
          nonempty (by omega)
      cases scanResult : scanned.answer with
      | some hit =>
        rw [compactSearch]
        dsimp only [located, quotient, current, scanned] at *
        simp only [scanResult]
        have positiveFuel : 1 ≤ budget + 1 := by omega
        have scaled := Nat.mul_le_mul_right ((3 * b).size + 1) positiveFuel
        omega
      | none =>
        by_cases remaining : scanned.calls < budget + 1
        · have later := ih (budget + 1 - scanned.calls) (by omega)
            (located.1 + 1)
          have laterFuel : budget + 1 - scanned.calls ≤ budget := by omega
          have scaled := Nat.mul_le_mul_right ((3 * b).size + 1) laterFuel
          rw [compactSearch]
          dsimp only [located, quotient, current, scanned] at *
          simp only [scanResult, dite_eq_left remaining, dite_eq_left consumes]
          simp only [Nat.succ_mul] at *
          omega
        · rw [compactSearch]
          dsimp only [located, quotient, current, scanned] at *
          simp only [scanResult, dite_eq_right remaining]
          have positiveFuel : 1 ≤ budget + 1 := by omega
          have scaled := Nat.mul_le_mul_right ((3 * b).size + 1) positiveFuel
          omega

/-- The quotient work is charged to oracle calls actually made, including
    early success, rather than to the caller's possibly larger allowance. -/
theorem compact_range_counts_le_calls (oracle : Int → Bool)
    (lower upper modulus b first fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    (compactSearch oracle lower upper modulus b first fuel).rangeCounts ≤
      (compactSearch oracle lower upper modulus b first fuel).calls *
        ((3 * b).size + 1) := by
  induction fuel using Nat.strongRecOn generalizing first with
  | ind fuel ih =>
    cases fuel with
    | zero => rw [compactSearch]; simp
    | succ budget =>
      let located := findFirstWithCalls lower upper modulus b first (first + 3 * b)
      let quotient := (located.1 : Int)
      let current := window ((lower : Int), (upper : Int)) (modulus : Int)
        (b : Int) quotient
      let scanned := scan oracle current.first current.last (budget + 1)
      have source := source_seek_logarithmic_count_calls lower upper modulus b
        first positiveB positiveModulus domain
      have countBound : located.2 ≤ (3 * b).size + 1 := source.2
      have sourceFound := source.1
      change (seek ((lower : Int), (upper : Int)) (modulus : Int)
        (b : Int) (first : Int) (3 * (b : Int)).toNat).answer =
          some quotient at sourceFound
      have nonempty : current.first ≤ current.last :=
        (found_shape ((lower : Int), (upper : Int)) (modulus : Int)
          (b : Int) (first : Int) quotient (3 * (b : Int)).toNat
          sourceFound).2.1
      have consumes : 0 < scanned.calls :=
        nonempty_consumes oracle current.first current.last (budget + 1)
          nonempty (by omega)
      have scaled := Nat.mul_le_mul_right ((3 * b).size + 1)
        (show 1 ≤ scanned.calls by omega)
      cases scanResult : scanned.answer with
      | some hit =>
        rw [compactSearch]
        dsimp only [located, quotient, current, scanned] at *
        simp only [scanResult]
        omega
      | none =>
        by_cases remaining : scanned.calls < budget + 1
        · have later := ih (budget + 1 - scanned.calls) (by omega)
            (located.1 + 1)
          rw [compactSearch]
          dsimp only [located, quotient, current, scanned] at *
          simp only [scanResult, dite_eq_left remaining, dite_eq_left consumes]
          simp only [Nat.add_mul]
          omega
        · rw [compactSearch]
          dsimp only [located, quotient, current, scanned] at *
          simp only [scanResult, dite_eq_right remaining]
          omega

end Cryptopals.PaddingFastSourceSingle47
