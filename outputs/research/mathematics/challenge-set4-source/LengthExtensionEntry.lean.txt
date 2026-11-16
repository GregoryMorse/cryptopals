import Solution4_29
import Solution4_30

set_option autoImplicit false

/-! Complete finite public-state continuation. The client builds actual
payload/tag pairs, submits them to a Boolean verifier and returns the first
accepted pair. Secret keys and correct lengths occur only in theorems. -/
namespace Cryptopals.LengthExtensionEntry
open FixedXor MerkleDamgard

structure Forgery (Tag : Type) where
  payload : List Byte
  tag : Tag

def build {Tag : Type} (bigEndian : Bool) (resume : Tag → Nat → List Byte → Tag)
    (publicState : Tag) (message suffix : List Byte) (guess : Nat) : Forgery Tag :=
  let padding := glue bigEndian (guess + message.length)
  { payload := message ++ padding ++ suffix
    tag := resume publicState (guess + message.length + padding.length) suffix }

def choose {Tag : Type} (verify : Forgery Tag → Bool) : List (Forgery Tag) → Option (Forgery Tag)
  | [] => none
  | candidate :: rest => if verify candidate then some candidate else choose verify rest

def queries {Tag : Type} (verify : Forgery Tag → Bool) : List (Forgery Tag) → Nat
  | [] => 0
  | candidate :: rest => 1 + if verify candidate then 0 else queries verify rest

def search {Tag : Type} (verify : Forgery Tag → Bool) (make : Nat → Forgery Tag)
    (guesses : List Nat) : Option (Forgery Tag) := choose verify (guesses.map make)

theorem choose_sound {Tag : Type} (verify : Forgery Tag → Bool)
    (candidates : List (Forgery Tag)) (answer : Forgery Tag)
    (found : choose verify candidates = some answer) :
    answer ∈ candidates ∧ verify answer = true := by
  induction candidates with
  | nil => simp [choose] at found
  | cons candidate rest ih =>
    by_cases accepted : verify candidate = true
    · simp only [choose, accepted, ↓reduceIte, Option.some.injEq] at found
      subst answer
      exact ⟨List.mem_cons_self, accepted⟩
    · simp only [choose, accepted] at found
      have result := ih found
      exact ⟨List.mem_cons_of_mem _ result.1, result.2⟩

theorem choose_complete {Tag : Type} (verify : Forgery Tag → Bool)
    (candidates : List (Forgery Tag)) (candidate : Forgery Tag)
    (inside : candidate ∈ candidates) (accepted : verify candidate = true) :
    ∃ answer, choose verify candidates = some answer := by
  induction candidates with
  | nil => simp at inside
  | cons first rest ih =>
    by_cases firstAccepted : verify first = true
    · exact ⟨first, by simp [choose, firstAccepted]⟩
    · have tail : candidate ∈ rest := by
        rcases List.mem_cons.mp inside with same | member
        · subst candidate; contradiction
        · exact member
      obtain ⟨answer, found⟩ := ih tail
      exact ⟨answer, by simp [choose, firstAccepted, found]⟩

theorem choose_none_iff {Tag : Type} (verify : Forgery Tag → Bool)
    (candidates : List (Forgery Tag)) :
    choose verify candidates = none ↔ ∀ candidate ∈ candidates, verify candidate = false := by
  induction candidates with
  | nil => simp [choose]
  | cons candidate rest ih =>
    cases accepted : verify candidate <;> simp [choose, accepted, ih]

theorem finite_query_cap {Tag : Type} (verify : Forgery Tag → Bool)
    (candidates : List (Forgery Tag)) : queries verify candidates ≤ candidates.length := by
  induction candidates with
  | nil => exact Nat.le_refl 0
  | cons candidate rest ih =>
    cases accepted : verify candidate <;> simp [queries, accepted] <;> omega

theorem returned_candidate_constructed {Tag : Type} (verify : Forgery Tag → Bool)
    (make : Nat → Forgery Tag) (guesses : List Nat) (answer : Forgery Tag)
    (found : search verify make guesses = some answer) :
    (∃ guess ∈ guesses, make guess = answer) ∧ verify answer = true := by
  have sound := choose_sound verify (guesses.map make) answer found
  exact ⟨List.mem_map.mp sound.1, sound.2⟩

theorem in_range_accepted_search_returns {Tag : Type} (verify : Forgery Tag → Bool)
    (make : Nat → Forgery Tag) (guesses : List Nat) (guess : Nat)
    (inside : guess ∈ guesses) (accepted : verify (make guess) = true) :
    ∃ answer, search verify make guesses = some answer ∧ verify answer = true := by
  obtain ⟨answer, found⟩ := choose_complete verify (guesses.map make) (make guess)
    (List.mem_map.mpr ⟨guess, inside, rfl⟩) accepted
  exact ⟨answer, found, (choose_sound verify _ answer found).2⟩

theorem search_query_cap {Tag : Type} (verify : Forgery Tag → Bool)
    (make : Nat → Forgery Tag) (guesses : List Nat) :
    queries verify (guesses.map make) ≤ guesses.length := by
  simpa only [List.length_map] using finite_query_cap verify (guesses.map make)

theorem payload_bounds {Tag : Type} (bigEndian : Bool) (resume : Tag → Nat → List Byte → Tag)
    (publicState : Tag) (message suffix : List Byte) (guess : Nat) :
    message.length + suffix.length + 9 ≤ (build bigEndian resume publicState message suffix guess).payload.length ∧
    (build bigEndian resume publicState message suffix guess).payload.length ≤ message.length + suffix.length + 72 := by
  have bounds := glue_length_bounds bigEndian (guess + message.length)
  simp only [build, List.length_append]
  omega

theorem payload_is_new {Tag : Type} (bigEndian : Bool) (resume : Tag → Nat → List Byte → Tag)
    (publicState : Tag) (message suffix : List Byte) (guess : Nat) :
    (build bigEndian resume publicState message suffix guess).payload ≠ message := by
  have lower := (payload_bounds bigEndian resume publicState message suffix guess).1
  intro same
  rw [same] at lower
  omega

theorem guessed_processed_alignment (bigEndian : Bool) (message : List Byte) (guess : Nat) :
    (guess + message.length + (glue bigEndian (guess + message.length)).length) % 64 = 0 :=
  padded_length_aligned bigEndian (guess + message.length)

def continuationWork (bigEndian : Bool) (message suffix : List Byte) (guess : Nat) : Nat :=
  let processed := guess + message.length + (glue bigEndian (guess + message.length)).length
  (blocks (suffix ++ glue bigEndian (processed + suffix.length))).length

theorem continuation_work_cap (bigEndian : Bool) (message suffix : List Byte) (guess : Nat) :
    continuationWork bigEndian message suffix guess ≤ (suffix.length + 72) / 64 := by
  unfold continuationWork
  simp only [blocks, List.length_map, List.length_range, List.length_append]
  apply Nat.div_le_div_right
  have bound := (glue_length_bounds bigEndian
    (guess + message.length + (glue bigEndian (guess + message.length)).length + suffix.length)).2
  omega

theorem total_continuation_work_cap (bigEndian : Bool) (message suffix : List Byte) (guesses : List Nat) :
    (guesses.map (continuationWork bigEndian message suffix)).sum ≤
      guesses.length * ((suffix.length + 72) / 64) := by
  induction guesses with
  | nil => simp
  | cons guess rest ih =>
    have bound := continuation_work_cap bigEndian message suffix guess
    simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.succ_mul]
    omega

def sha1Candidate (publicState : SHA1.State) (message suffix : List Byte) (guess : Nat) : Forgery SHA1.State :=
  build true SHA1Extension.resume publicState message suffix guess

def md4Candidate (publicState : MD4.State) (message suffix : List Byte) (guess : Nat) : Forgery MD4.State :=
  build false MD4.resume publicState message suffix guess

def sha1Search (verify : Forgery SHA1.State → Bool) (publicState : SHA1.State)
    (message suffix : List Byte) (guesses : List Nat) : Option (Forgery SHA1.State) :=
  search verify (sha1Candidate publicState message suffix) guesses

def md4Search (verify : Forgery MD4.State → Bool) (publicState : MD4.State)
    (message suffix : List Byte) (guesses : List Nat) : Option (Forgery MD4.State) :=
  search verify (md4Candidate publicState message suffix) guesses

theorem sha1_true_length_tag (key message suffix : List Byte) (publicState : SHA1.State)
    (observed : publicState = SHA1.prefixMac key message) :
    SHA1.prefixMac key (sha1Candidate publicState message suffix key.length).payload =
      (sha1Candidate publicState message suffix key.length).tag := by
  simpa only [sha1Candidate, build, observed] using SHA1Extension.actual_prefix_mac_extension key message suffix

theorem md4_true_length_tag (key message suffix : List Byte) (publicState : MD4.State)
    (observed : publicState = MD4.digest (key ++ message)) :
    MD4.digest (key ++ (md4Candidate publicState message suffix key.length).payload) =
      (md4Candidate publicState message suffix key.length).tag := by
  simpa only [md4Candidate, build, observed] using MD4.actual_prefix_mac_extension key message suffix

theorem sha1_complete (verify : Forgery SHA1.State → Bool) (publicState : SHA1.State)
    (key message suffix : List Byte) (guesses : List Nat)
    (observed : publicState = SHA1.prefixMac key message)
    (honest : ∀ candidate, verify candidate = true ↔ SHA1.prefixMac key candidate.payload = candidate.tag)
    (inside : key.length ∈ guesses) :
    ∃ answer, sha1Search verify publicState message suffix guesses = some answer ∧ verify answer = true := by
  apply in_range_accepted_search_returns verify _ guesses key.length inside
  exact (honest _).mpr (sha1_true_length_tag key message suffix publicState observed)

theorem md4_complete (verify : Forgery MD4.State → Bool) (publicState : MD4.State)
    (key message suffix : List Byte) (guesses : List Nat)
    (observed : publicState = MD4.digest (key ++ message))
    (honest : ∀ candidate, verify candidate = true ↔ MD4.digest (key ++ candidate.payload) = candidate.tag)
    (inside : key.length ∈ guesses) :
    ∃ answer, md4Search verify publicState message suffix guesses = some answer ∧ verify answer = true := by
  apply in_range_accepted_search_returns verify _ guesses key.length inside
  exact (honest _).mpr (md4_true_length_tag key message suffix publicState observed)

theorem sha1_returned_full_result (verify : Forgery SHA1.State → Bool) (publicState : SHA1.State)
    (key message suffix : List Byte) (guesses : List Nat) (answer : Forgery SHA1.State)
    (honest : ∀ candidate, verify candidate = true ↔ SHA1.prefixMac key candidate.payload = candidate.tag)
    (found : sha1Search verify publicState message suffix guesses = some answer) :
    (∃ guess ∈ guesses, answer = sha1Candidate publicState message suffix guess) ∧
    SHA1.prefixMac key answer.payload = answer.tag ∧ answer.payload ≠ message := by
  obtain ⟨⟨guess, member, built⟩, accepted⟩ := returned_candidate_constructed verify _ guesses answer found
  refine ⟨⟨guess, member, built.symm⟩, (honest answer).mp accepted, ?_⟩
  rw [← built]
  exact payload_is_new true SHA1Extension.resume publicState message suffix guess

theorem md4_returned_full_result (verify : Forgery MD4.State → Bool) (publicState : MD4.State)
    (key message suffix : List Byte) (guesses : List Nat) (answer : Forgery MD4.State)
    (honest : ∀ candidate, verify candidate = true ↔ MD4.digest (key ++ candidate.payload) = candidate.tag)
    (found : md4Search verify publicState message suffix guesses = some answer) :
    (∃ guess ∈ guesses, answer = md4Candidate publicState message suffix guess) ∧
    MD4.digest (key ++ answer.payload) = answer.tag ∧ answer.payload ≠ message := by
  obtain ⟨⟨guess, member, built⟩, accepted⟩ := returned_candidate_constructed verify _ guesses answer found
  refine ⟨⟨guess, member, built.symm⟩, (honest answer).mp accepted, ?_⟩
  rw [← built]
  exact payload_is_new false MD4.resume publicState message suffix guess

theorem sha1_finite_queries (verify : Forgery SHA1.State → Bool) (publicState : SHA1.State)
    (message suffix : List Byte) (guesses : List Nat) :
    queries verify (guesses.map (sha1Candidate publicState message suffix)) ≤ guesses.length :=
  search_query_cap verify _ guesses

theorem md4_finite_queries (verify : Forgery MD4.State → Bool) (publicState : MD4.State)
    (message suffix : List Byte) (guesses : List Nat) :
    queries verify (guesses.map (md4Candidate publicState message suffix)) ≤ guesses.length :=
  search_query_cap verify _ guesses

end Cryptopals.LengthExtensionEntry
