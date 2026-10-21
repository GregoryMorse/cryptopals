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

def run : IO Unit := IO.println "HMAC: a correct next byte uniquely maximizes ideal prefix timing."
end Cryptopals.HMACTiming
