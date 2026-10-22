import MD4SourceByteBridge55

set_option autoImplicit false

namespace Cryptopals.MD4HostRetry55

open Cryptopals.MD4SourceByteBridge55

abbrev Bytes := Cryptopals.MD4SourceByteBridge55.Bytes

/-- The host's fallback source is a literal 64-byte all-zero block. -/
def zeroBytes : Bytes :=
  encode Cryptopals.MD4ZeroCompletion55.zeroInitial

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem zero_bytes_literal : zeroBytes.toList = List.replicate 64 0 := by
  decide +kernel

theorem zero_attempt :
    attemptBytes zeroBytes =
      some (1, encode Cryptopals.MD4ZeroCompletion55.candidate) := by
  simp [attemptBytes, zeroBytes, decode_encode,
    Cryptopals.MD4WangTotalSearch55.zero_attempt_succeeds]

/-- Count only outer 64-byte attempts. The inner Naito index is not the host's
    reported `attempts` count. -/
def countedSearchWith (select : Bytes → Option (Nat × Bytes)) :
    List Bytes → Nat → Option (Nat × Bytes)
  | [], _ => none
  | input :: rest, ordinal =>
      match select input with
      | some (_, candidate) => some (ordinal, candidate)
      | none => countedSearchWith select rest (ordinal + 1)

theorem counted_search_with_collision
    (select : Bytes → Option (Nat × Bytes))
    (good : ∀ input inner candidate, select input = some (inner, candidate) →
      candidate.toList ≠ (partnerBytes candidate).toList ∧
      Cryptopals.MD4.digest candidate.toList =
        Cryptopals.MD4.digest (partnerBytes candidate).toList)
    (inputs : List Bytes) (ordinal reported : Nat)
    (candidate : Bytes)
    (found : countedSearchWith select inputs ordinal = some (reported, candidate)) :
    candidate.toList ≠ (partnerBytes candidate).toList ∧
    Cryptopals.MD4.digest candidate.toList =
      Cryptopals.MD4.digest (partnerBytes candidate).toList := by
  induction inputs generalizing ordinal with
  | nil => simp [countedSearchWith] at found
  | cons first rest ih =>
      cases attempted : select first with
      | none =>
          exact ih (ordinal + 1)
            (by simpa only [countedSearchWith, attempted] using found)
      | some result =>
          obtain ⟨inner, actual⟩ := result
          have same : reported = ordinal ∧ candidate = actual := by
            simpa only [countedSearchWith, attempted, Option.some.injEq,
              Prod.mk.injEq] using found.symm
          obtain ⟨_, rfl⟩ := same
          exact good first inner candidate attempted

theorem counted_search_with_bounds
    (select : Bytes → Option (Nat × Bytes))
    (inputs : List Bytes) (ordinal reported : Nat)
    (candidate : Bytes)
    (found : countedSearchWith select inputs ordinal = some (reported, candidate)) :
    ordinal ≤ reported ∧ reported < ordinal + inputs.length := by
  induction inputs generalizing ordinal with
  | nil => simp [countedSearchWith] at found
  | cons first rest ih =>
      cases attempted : select first with
      | none =>
          have tail := ih (ordinal + 1)
            (by simpa only [countedSearchWith, attempted] using found)
          simp only [List.length_cons]
          omega
      | some result =>
          have same : reported = ordinal := by
            cases result with
            | mk inner actual =>
                simpa only [countedSearchWith, attempted,
                  Option.some.injEq, Prod.mk.injEq] using
                  (congrArg Prod.fst (Option.some.inj
                    (by simpa only [countedSearchWith, attempted] using found.symm)))
          simp [same]

def countedSearch (inputs : List Bytes) (ordinal : Nat) : Option (Nat × Bytes) :=
  countedSearchWith attemptBytes inputs ordinal

theorem counted_search_collision (inputs : List Bytes) (ordinal reported : Nat)
    (candidate : Bytes)
    (found : countedSearch inputs ordinal = some (reported, candidate)) :
    candidate.toList ≠ (partnerBytes candidate).toList ∧
    Cryptopals.MD4.digest candidate.toList =
      Cryptopals.MD4.digest (partnerBytes candidate).toList :=
  counted_search_with_collision attemptBytes
    (fun input inner result selected =>
      attempt_bytes_collision input result inner selected)
    inputs ordinal reported candidate found

theorem counted_search_bounds (inputs : List Bytes) (ordinal reported : Nat)
    (candidate : Bytes)
    (found : countedSearch inputs ordinal = some (reported, candidate)) :
    ordinal ≤ reported ∧ reported < ordinal + inputs.length :=
  counted_search_with_bounds attemptBytes inputs ordinal reported candidate found

/-- Source-shaped capped random attempts followed by one certified zero-block
    fallback, with the exact one-based outer count shown to the user. -/
def completeCounted (inputs : List Bytes) : Option (Nat × Bytes) :=
  match countedSearch inputs 1 with
  | some result => some result
  | none => (attemptBytes zeroBytes).map
      fun result => (inputs.length + 1, result.2)

theorem complete_counted_collision (inputs : List Bytes) :
    ∃ ordinal candidate,
      completeCounted inputs = some (ordinal, candidate) ∧
      1 ≤ ordinal ∧ ordinal ≤ inputs.length + 1 ∧
      candidate.toList ≠ (partnerBytes candidate).toList ∧
      Cryptopals.MD4.digest candidate.toList =
        Cryptopals.MD4.digest (partnerBytes candidate).toList := by
  cases found : countedSearch inputs 1 with
  | none =>
      refine ⟨inputs.length + 1,
        encode Cryptopals.MD4ZeroCompletion55.candidate, ?_, ?_, ?_, ?_⟩
      · simp [completeCounted, found, zero_attempt]
      · omega
      · omega
      · exact attempt_bytes_collision zeroBytes
          (encode Cryptopals.MD4ZeroCompletion55.candidate) 1
          zero_attempt
  | some result =>
      obtain ⟨ordinal, candidate⟩ := result
      have bounds := counted_search_bounds inputs 1 ordinal candidate found
      have collision := counted_search_collision inputs 1 ordinal candidate found
      exact ⟨ordinal, candidate, by simp [completeCounted, found],
        bounds.1, by omega, collision⟩

end Cryptopals.MD4HostRetry55
