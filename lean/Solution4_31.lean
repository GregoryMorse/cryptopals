import Solution4_28
import Solution1_3

/-! HMAC-SHA1 construction and exact early-exit prefix timing. -/
namespace Cryptopals.HMACTiming
open Cryptopals.FixedXor Cryptopals.SingleByteXor

def stateBytes (state : Cryptopals.SHA1.State) : List Byte :=
  state.toList.flatMap fun word =>
    (Vector.ofFn (n := 4) fun index => BitVec.ofNat 8 (word.toNat >>> (8 * (3-index.val)))).toList

theorem state_bytes_length (state : Cryptopals.SHA1.State) : (stateBytes state).length = 20 := by
  simp [stateBytes, List.length_flatMap, List.map_const']

def sha1Bytes (data : List Byte) : List Byte := stateBytes (Cryptopals.SHA1.digest data)
def normalizeKey (key : List Byte) : List Byte :=
  if key.length > 64 then sha1Bytes key else key

theorem normalized_key_fits (key : List Byte) : (normalizeKey key).length ≤ 64 := by
  unfold normalizeKey
  split
  · simp [sha1Bytes, state_bytes_length]
  · omega

def keyBlock (key : List Byte) : List Byte :=
  normalizeKey key ++ List.replicate (64 - (normalizeKey key).length) 0

theorem key_block_length (key : List Byte) : (keyBlock key).length = 64 := by
  have bound := normalized_key_fits key
  simp only [keyBlock, List.length_append, List.length_replicate]
  omega

def hmac (key message : List Byte) : Cryptopals.SHA1.State :=
  let block := keyBlock key
  Cryptopals.SHA1.digest ((block.map fun byte => byte ^^^ 0x5c) ++
    sha1Bytes ((block.map fun byte => byte ^^^ 0x36) ++ message))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem rfc2202_jefe :
    hmac (ascii "Jefe") (ascii "what do ya want for nothing?") =
      (⟨#[0xeffcdf6a,0xe5eb2fa2,0xd27416d5,0xf184df9c,0x259a7c79], by rfl⟩ : Cryptopals.SHA1.State) := by
  decide +kernel

def prefixLength : List Byte → List Byte → Nat
  | correct :: rest, candidate :: tail =>
      if correct = candidate then 1 + prefixLength rest tail else 0
  | _, _ => 0

theorem matching_prefix_length (data : List Byte) : prefixLength data data = data.length := by
  induction data with
  | nil => rfl
  | cons byte rest ih => simp [prefixLength, ih, Nat.add_comm]

theorem common_prefix_delay (prefixBytes left right : List Byte) :
    prefixLength (prefixBytes ++ left) (prefixBytes ++ right) =
      prefixBytes.length + prefixLength left right := by
  induction prefixBytes with
  | nil => simp
  | cons byte rest ih => simp [prefixLength, ih, Nat.add_assoc, Nat.add_comm]

theorem prefix_count_bounded (expected candidate : List Byte) :
    prefixLength expected candidate ≤ expected.length ∧
      prefixLength expected candidate ≤ candidate.length := by
  induction expected generalizing candidate with
  | nil => simp [prefixLength]
  | cons correct rest ih =>
      cases candidate with
      | nil => simp [prefixLength]
      | cons byte tail =>
          by_cases same : correct = byte
          · have bound := ih tail
            simp only [prefixLength, ite_eq_left same, List.length_cons]
            omega
          · simp [prefixLength, same]

theorem full_prefix_iff_equal (expected candidate : List Byte)
    (sameLength : expected.length = candidate.length) :
    prefixLength expected candidate = expected.length ↔ expected = candidate := by
  constructor
  · intro complete
    induction expected generalizing candidate with
    | nil => simpa using (List.eq_nil_of_length_eq_zero sameLength.symm).symm
    | cons correct rest ih =>
        cases candidate with
        | nil => simp at sameLength
        | cons byte tail =>
            by_cases same : correct = byte
            · simp only [prefixLength, ite_eq_left same, List.length_cons] at complete
              simp only [List.length_cons, Nat.succ.injEq] at sameLength
              have remainder : prefixLength rest tail = rest.length := by omega
              rw [same, ih tail sameLength remainder]
            · simp only [prefixLength, ite_eq_right same, List.length_cons] at complete
              omega
  · intro same
    subst candidate
    exact matching_prefix_length expected

def elapsed (expected candidate : List Byte) (baseline delay : Nat) : Nat :=
  baseline + delay * prefixLength expected candidate

def best (score : A → Int) (incumbent : A) : List A → A
  | [] => incumbent
  | candidate :: rest => best score
      (if score incumbent < score candidate then candidate else incumbent) rest

theorem best_ge_initial (score : A → Int) (values : List A) (initial : A) :
    score initial ≤ score (best score initial values) := by
  induction values generalizing initial with
  | nil => exact Int.le_refl _
  | cons candidate rest ih =>
      by_cases higher : score initial < score candidate
      · simp only [best, ite_eq_left higher]
        have bound := ih candidate
        omega
      · simpa only [best, ite_eq_right higher] using ih initial

theorem best_ge_member (score : A → Int) (values : List A) (initial value : A)
    (inside : value ∈ values) : score value ≤ score (best score initial values) := by
  induction values generalizing initial with
  | nil => simp at inside
  | cons candidate rest ih =>
      rcases List.mem_cons.mp inside with same | later
      · subst value
        by_cases higher : score initial < score candidate
        · simpa only [best, ite_eq_left higher] using best_ge_initial score rest candidate
        · simp only [best, ite_eq_right higher]
          have bound := best_ge_initial score rest initial
          omega
      · simpa only [best] using ih _ later

theorem best_recovers_unique (score : A → Int) (values : List A) (initial winner : A)
    (inside : winner ∈ values)
    (unique : ∀ other, other ≠ winner → score other < score winner) :
    best score initial values = winner := by
  by_cases same : best score initial values = winner
  · exact same
  · have maximal := best_ge_member score values initial winner inside
    have strict := unique _ same
    omega

theorem correct_next_byte_slower (prefixBytes expectedTail candidateTail : List Byte)
    (correct candidate : Byte) (different : candidate ≠ correct) (baseline delay : Nat)
    (positive : 0 < delay) :
    elapsed (prefixBytes ++ correct :: expectedTail) (prefixBytes ++ candidate :: candidateTail) baseline delay <
      elapsed (prefixBytes ++ correct :: expectedTail) (prefixBytes ++ correct :: candidateTail) baseline delay := by
  simp [elapsed, common_prefix_delay, prefixLength, Ne.symm different, Nat.mul_add]
  omega

theorem recover_next_byte (prefixBytes expectedTail candidateTail : List Byte)
    (correct : Byte) (baseline delay : Nat) (positive : 0 < delay) :
    best (fun candidate => (elapsed (prefixBytes ++ correct :: expectedTail)
      (prefixBytes ++ candidate :: candidateTail) baseline delay : Int)) 0 keys = correct := by
  apply best_recovers_unique _ _ _ _ (all_keys correct)
  intro candidate different
  exact Int.ofNat_lt.mpr (correct_next_byte_slower _ _ _ _ _ different _ _ positive)

/-- The manual host route starts with twenty zero bytes and, at each
position, ranks all 256 replacements while later bytes remain zero. -/
def recoverIdeal (expected : List Byte) (baseline delay : Nat) :
    (known remaining : List Byte) → List Byte
  | known, [] => known
  | known, _ :: rest =>
      let selected := best (fun candidate =>
        (elapsed expected
          (known ++ candidate :: List.replicate rest.length 0)
          baseline delay : Int)) 0 keys
      recoverIdeal expected baseline delay (known ++ [selected]) rest

theorem recover_ideal_all_bytes (known remaining : List Byte)
    (baseline delay : Nat) (positive : 0 < delay) :
    recoverIdeal (known ++ remaining) baseline delay known remaining =
      known ++ remaining := by
  induction remaining generalizing known with
  | nil => simp [recoverIdeal]
  | cons correct rest ih =>
      have selected :
          best (fun candidate =>
            (elapsed (known ++ correct :: rest)
              (known ++ candidate :: List.replicate rest.length 0)
              baseline delay : Int)) 0 keys = correct :=
        recover_next_byte known rest (List.replicate rest.length 0)
          correct baseline delay positive
      simp only [recoverIdeal, selected]
      simpa [List.append_assoc] using ih (known ++ [correct])

/-- Every accepted full-length tag is exact, and the finite ideal scan
always produces one. Thus wrong-answer and no-answer events are empty. -/
theorem ideal_recovery_verified (expected : List Byte)
    (baseline delay : Nat) (positive : 0 < delay) :
    let candidate := recoverIdeal expected baseline delay [] expected
    candidate = expected ∧
      prefixLength expected candidate = expected.length := by
  dsimp
  have exact := recover_ideal_all_bytes [] expected baseline delay positive
  have recovered : recoverIdeal expected baseline delay [] expected = expected := by
    simpa using exact
  exact ⟨recovered, by rw [recovered]; exact matching_prefix_length expected⟩

/-- The actual source's early verifier checks can only reduce this count:
one complete 256-candidate scan per tag byte and one final verifier query. -/
def idealFullScanQueries : List Byte → Nat
  | [] => 1
  | _ :: rest => 256 + idealFullScanQueries rest

theorem ideal_full_scan_queries (expected : List Byte) :
    idealFullScanQueries expected = 256 * expected.length + 1 := by
  induction expected with
  | nil => rfl
  | cons _ rest ih =>
      simp only [idealFullScanQueries, List.length_cons, ih]
      omega

theorem sha1_tag_ideal_query_cap (expected : List Byte)
    (length : expected.length = 20) :
    idealFullScanQueries expected = 5121 := by
  rw [ideal_full_scan_queries, length]

/-- For every HMAC key and message, ideal timing recovers the complete tag;
the final verifier accepts it, and any early acceptance is the same tag. -/
theorem ideal_hmac_decision (key message : List Byte)
    (baseline delay : Nat) (positive : 0 < delay) :
    let expected := stateBytes (hmac key message)
    recoverIdeal expected baseline delay [] expected = expected ∧
      idealFullScanQueries expected = 5121 ∧
      (∀ candidate : List Byte,
        candidate.length = 20 →
        prefixLength expected candidate = 20 → candidate = expected) := by
  dsimp
  have length : (stateBytes (hmac key message)).length = 20 :=
    state_bytes_length _
  refine ⟨(ideal_recovery_verified _ baseline delay positive).1,
    sha1_tag_ideal_query_cap _ length, ?_⟩
  intro candidate candidateLength accepted
  have sameLength : (stateBytes (hmac key message)).length = candidate.length :=
    length.trans candidateLength.symm
  exact ((full_prefix_iff_equal _ candidate sameLength).mp
    (by simpa only [length] using accepted)).symm

def run : IO Unit := IO.println "HMAC: a correct next byte uniquely maximizes ideal prefix timing."
end Cryptopals.HMACTiming
