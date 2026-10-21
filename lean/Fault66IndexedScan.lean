import Fault66Classifier

/-! A finite x-coordinate scan with the same monotone cursor discipline as
the Python/C# Challenge 66 attacks. A witness at x guarantees that the
scanner finishes by x, even when it accepts an earlier candidate. -/
namespace Cryptopals.FaultOracle

variable {G : Type}

def indexedProbe (point : Nat → Option G) (target : G → Option Bool)
    (observe : G → Bool) (x : Nat) : Option Bool :=
  match point x with
  | none => none
  | some candidate =>
      match target candidate with
      | none => none
      | some targeted =>
          if observe candidate then some (!targeted) else none

theorem indexed_probe_of_accepted
    (point : Nat → Option G) (target : G → Option Bool)
    (observe : G → Bool) (x : Nat) (candidate : G)
    (targeted : Bool)
    (lift : point x = some candidate)
    (classified : target candidate = some targeted)
    (clear : observe candidate = true) :
    indexedProbe point target observe x = some (!targeted) := by
  simp [indexedProbe, lift, classified, clear]

def indexedScan (point : Nat → Option G) (target : G → Option Bool)
    (observe : G → Bool) : Nat → Nat → Option (Bool × Nat)
  | 0, _ => none
  | fuel + 1, start =>
      match indexedProbe point target observe start with
      | some bit => some (bit, start + 1)
      | none => indexedScan point target observe fuel (start + 1)

theorem indexed_scan_sound
    (point : Nat → Option G) (target : G → Option Bool)
    (observe : G → Bool) (actual : Bool)
    (valid : ∀ x bit, indexedProbe point target observe x = some bit →
      bit = actual) (fuel start : Nat) :
    ∀ bit next, indexedScan point target observe fuel start =
      some (bit, next) → bit = actual := by
  induction fuel generalizing start with
  | zero => simp [indexedScan]
  | succ remaining ih =>
      intro bit next result
      cases hit : indexedProbe point target observe start with
      | none =>
          simp only [indexedScan, hit] at result
          exact ih (start + 1) bit next result
      | some found =>
          simp only [indexedScan, hit, Option.some.injEq,
            Prod.mk.injEq] at result
          exact result.1.symm.trans (valid start found hit)

/-- A successful scan consumes a nonempty interval of the finite x cursor;
    it cannot return a point beyond the supplied fuel. -/
theorem indexed_scan_cursor_bounds
    (point : Nat → Option G) (target : G → Option Bool)
    (observe : G → Bool) (fuel start : Nat) (bit : Bool) (next : Nat)
    (result : indexedScan point target observe fuel start = some (bit, next)) :
    start < next ∧ next ≤ start + fuel := by
  induction fuel generalizing start with
  | zero => simp [indexedScan] at result
  | succ remaining ih =>
      cases hit : indexedProbe point target observe start with
      | some found =>
          simp only [indexedScan, hit, Option.some.injEq, Prod.mk.injEq]
            at result
          omega
      | none =>
          simp only [indexedScan, hit] at result
          have tail := ih (start + 1) result
          omega

theorem indexed_scan_complete_before_witness
    (point : Nat → Option G) (target : G → Option Bool)
    (observe : G → Bool) (witness : Nat) (bit : Bool)
    (accepted : indexedProbe point target observe witness = some bit)
    (fuel start : Nat) (reachable : start ≤ witness)
    (within : witness < start + fuel) :
    ∃ found next,
      indexedScan point target observe fuel start = some (found, next) ∧
      next ≤ witness + 1 := by
  induction fuel generalizing start with
  | zero => omega
  | succ remaining ih =>
      cases hit : indexedProbe point target observe start with
      | some found =>
          exact ⟨found, start + 1, by simp [indexedScan, hit], by omega⟩
      | none =>
          have before : start < witness := by
            by_contra notBefore
            have same : start = witness := by omega
            rw [same] at hit
            rw [accepted] at hit
            contradiction
          obtain ⟨found, next, scanned, bound⟩ :=
            ih (start + 1) (by omega) (by omega)
          exact ⟨found, next, by simpa [indexedScan, hit] using scanned,
            bound⟩

theorem indexed_scan_recovers_before_witness
    (point : Nat → Option G) (target : G → Option Bool)
    (observe : G → Bool) (actual : Bool)
    (valid : ∀ x bit, indexedProbe point target observe x = some bit →
      bit = actual)
    (witness : Nat) (accepted :
      indexedProbe point target observe witness = some actual)
    (fuel start : Nat) (reachable : start ≤ witness)
    (within : witness < start + fuel) :
    ∃ next,
      indexedScan point target observe fuel start = some (actual, next) ∧
      next ≤ witness + 1 := by
  obtain ⟨found, next, result, bound⟩ :=
    indexed_scan_complete_before_witness point target observe witness actual
      accepted fuel start reachable within
  have equal := indexed_scan_sound point target observe actual valid
    fuel start found next result
  exact ⟨next, by simpa only [equal] using result, bound⟩

/-- Recover consecutive bits while advancing the same monotone x cursor.
    The callback is the observed victim oracle; the true bits occur only in
    the proof statement, never in the recovery program. -/
def indexedRecover (point : Nat → Option G)
    (target : Nat → G → Option Bool) (observe : G → Bool)
    (limit : Nat) : Nat → Nat → Nat → Option (List Bool × Nat)
  | 0, _, cursor => some ([], cursor)
  | remaining + 1, stage, cursor =>
      match indexedScan point (target stage) observe
          (limit + 1 - cursor) cursor with
      | none => none
      | some (bit, nextCursor) =>
          match indexedRecover point target observe limit
              remaining (stage + 1) nextCursor with
          | none => none
          | some (bits, finalCursor) => some (bit :: bits, finalCursor)

def expectedBits (actual : Nat → Bool) : Nat → Nat → List Bool
  | 0, _ => []
  | remaining + 1, stage =>
      actual stage :: expectedBits actual remaining (stage + 1)

/-- All successful stages share a single finite x-coordinate budget.  The
    number of returned bits is exactly the requested number of stages. -/
theorem indexed_recover_cursor_bounds
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (limit steps stage cursor : Nat)
    (bits : List Bool) (finalCursor : Nat)
    (initial : cursor ≤ limit + 1)
    (result : indexedRecover point target observe limit steps stage cursor =
      some (bits, finalCursor)) :
    cursor ≤ finalCursor ∧ finalCursor ≤ limit + 1 ∧ bits.length = steps := by
  induction steps generalizing stage cursor bits finalCursor with
  | zero =>
      simp only [indexedRecover, Option.some.injEq, Prod.mk.injEq] at result
      rcases result with ⟨rfl, rfl⟩
      simp [initial]
  | succ remaining ih =>
      cases scan : indexedScan point (target stage) observe
          (limit + 1 - cursor) cursor with
      | none => simp [indexedRecover, scan] at result
      | some pair =>
          obtain ⟨found, nextCursor⟩ := pair
          cases rest : indexedRecover point target observe limit
              remaining (stage + 1) nextCursor with
          | none => simp [indexedRecover, scan, rest] at result
          | some pair =>
              obtain ⟨restBits, restCursor⟩ := pair
              simp only [indexedRecover, scan, rest,
                Option.some.injEq, Prod.mk.injEq] at result
              rcases result with ⟨rfl, rfl⟩
              have scanBounds := indexed_scan_cursor_bounds point
                (target stage) observe (limit + 1 - cursor) cursor
                found nextCursor scan
              have nextBound : nextCursor ≤ limit + 1 := by omega
              have tail := ih (stage + 1) nextCursor restBits restCursor
                nextBound rest
              simp only [List.length_cons]
              omega

theorem indexed_recover_from_schedule
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (witness : Nat → Nat) (limit : Nat)
    (steps stage cursor : Nat)
    (increasing : ∀ index, stage ≤ index → index < stage + steps →
      witness index + 1 ≤ witness (index + 1))
    (bounded : ∀ index, stage ≤ index → index < stage + steps →
      witness index ≤ limit)
    (valid : ∀ index, stage ≤ index → index < stage + steps →
      ∀ x bit,
      indexedProbe point (target index) observe x = some bit →
        bit = actual index)
    (accepted : ∀ index, stage ≤ index → index < stage + steps →
      indexedProbe point (target index) observe (witness index) =
        some (actual index))
    (start : cursor ≤ witness stage) :
    ∃ finalCursor,
      indexedRecover point target observe limit steps stage cursor =
        some (expectedBits actual steps stage, finalCursor) ∧
      finalCursor ≤ witness (stage + steps) + 1 := by
  induction steps generalizing stage cursor with
  | zero =>
      exact ⟨cursor, rfl, by simpa using Nat.le_trans start (Nat.le_succ _)⟩
  | succ remaining ih =>
      obtain ⟨nextCursor, first, firstBound⟩ :=
        indexed_scan_recovers_before_witness point (target stage)
          observe (actual stage) (valid stage (by omega) (by omega))
          (witness stage) (accepted stage (by omega) (by omega))
          (limit + 1 - cursor) cursor start (by
            have hbound := bounded stage (by omega) (by omega)
            omega)
      have nextStart : nextCursor ≤ witness (stage + 1) := by
        have hinc := increasing stage (by omega) (by omega)
        omega
      have increasingTail : ∀ index, stage + 1 ≤ index →
          index < stage + 1 + remaining →
          witness index + 1 ≤ witness (index + 1) := by
        intro index low high
        exact increasing index (by omega) (by omega)
      have boundedTail : ∀ index, stage + 1 ≤ index →
          index < stage + 1 + remaining → witness index ≤ limit := by
        intro index low high
        exact bounded index (by omega) (by omega)
      have validTail : ∀ index, stage + 1 ≤ index →
          index < stage + 1 + remaining → ∀ x bit,
            indexedProbe point (target index) observe x = some bit →
              bit = actual index := by
        intro index low high
        exact valid index (by omega) (by omega)
      have acceptedTail : ∀ index, stage + 1 ≤ index →
          index < stage + 1 + remaining →
          indexedProbe point (target index) observe (witness index) =
            some (actual index) := by
        intro index low high
        exact accepted index (by omega) (by omega)
      obtain ⟨finalCursor, rest, finalBound⟩ :=
        ih (stage + 1) nextCursor increasingTail boundedTail
          validTail acceptedTail nextStart
      refine ⟨finalCursor, ?_, ?_⟩
      · simp only [indexedRecover, first, rest, expectedBits]
      · have sameIndex : stage + 1 + remaining =
            stage + (remaining + 1) := by omega
        simpa only [sameIndex] using finalBound

variable [AddCommGroup G]

theorem indexed_classifier_probe_sound
    (point : Nat → Option G) (fault : G → G → Bool)
    (known : List Bool) (actual next : Bool) (later : List Bool)
    (x : Nat) (bit : Bool)
    (found : indexedProbe point (fun candidate => classify fault candidate known)
      (fun candidate => oracle fault candidate candidate
        (known ++ actual :: next :: later)) x = some bit) :
    bit = actual := by
  unfold indexedProbe at found
  cases hp : point x with
  | none => simp [hp] at found
  | some candidate =>
      cases hc : classify fault candidate known with
      | none => simp [hp, hc] at found
      | some targeted =>
          cases ho : oracle fault candidate candidate
              (known ++ actual :: next :: later) with
          | false => simp [hp, hc, ho] at found
          | true =>
              simp only [hp, hc, ho, ite_true, Option.some.injEq] at found
              have inferred := classify_no_fault_recovers_bit fault candidate
                known actual targeted next later hc ho
              exact found.symm.trans inferred.symm

theorem indexed_classifier_recovers_before_witness
    (point : Nat → Option G) (fault : G → G → Bool)
    (known : List Bool) (actual next : Bool) (later : List Bool)
    (witness fuel start : Nat) (reachable : start ≤ witness)
    (within : witness < start + fuel)
    (witnessPoint : ∃ candidate,
      point witness = some candidate ∧
      classify fault candidate known = some (!actual) ∧
      oracle fault candidate candidate
        (known ++ actual :: next :: later) = true) :
    ∃ cursor,
      indexedScan point (fun candidate => classify fault candidate known)
        (fun candidate => oracle fault candidate candidate
          (known ++ actual :: next :: later)) fuel start =
        some (actual, cursor) ∧ cursor ≤ witness + 1 := by
  obtain ⟨candidate, hp, hc, ho⟩ := witnessPoint
  have accepted :
      indexedProbe point (fun candidate => classify fault candidate known)
        (fun candidate => oracle fault candidate candidate
          (known ++ actual :: next :: later)) witness = some actual := by
    simp [indexedProbe, hp, hc, ho]
  exact indexed_scan_recovers_before_witness point
    (fun candidate => classify fault candidate known)
    (fun candidate => oracle fault candidate candidate
      (known ++ actual :: next :: later)) actual
    (by
      intro x bit found
      exact indexed_classifier_probe_sound point fault known actual next later
        x bit found)
    witness accepted fuel start reachable within

end Cryptopals.FaultOracle
