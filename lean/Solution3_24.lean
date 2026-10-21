import Solution3_22
import Solution3_18

/-! A 16-bit MT stream, complete finite seed space, and multiword timestamp tokens. -/
namespace Cryptopals.MTStream
open Cryptopals.FixedXor Cryptopals.MersenneTwister Cryptopals.CTR Cryptopals.FiniteSearch

abbrev Seed := BitVec 16

def wordByte (word : Word) (index : Nat) : Byte :=
  BitVec.ofNat 8 (word.toNat >>> (8 * (index % 4)))

def streamByte (seed : Word) (position : Nat) : Byte :=
  wordByte ((outputs (seeded seed) (position / 4 + 1)).getD (position / 4) 0) position

def crypt (seed : Seed) (data : List Byte) : List Byte :=
  applyStream (streamByte (seed.zeroExtend 32)) 0 data

theorem crypt_twice (seed : Seed) (data : List Byte) :
    crypt seed (crypt seed data) = data := applyStream_twice _ _ _

theorem crypt_length (seed : Seed) (data : List Byte) :
    (crypt seed data).length = data.length := applyStream_length _ _ _

def seeds : List Seed := List.ofFn fun index : Fin 65536 => BitVec.ofFin index

theorem every_16bit_seed_searched (seed : Seed) : seed ∈ seeds := by
  apply List.mem_ofFn.mpr
  exact ⟨seed.toFin, rfl⟩

theorem seed_space_size : seeds.length = 65536 := by simp only [seeds, List.length_ofFn]

def suffixModel (ciphertext suffix : List Byte) (seed : Seed) : List Byte :=
  (crypt seed ciphertext).drop (ciphertext.length - suffix.length)

def recover (ciphertext suffix : List Byte) : List Seed :=
  matching (suffixModel ciphertext suffix) suffix seeds

theorem true_seed_matches (seed : Seed) (prefixBytes suffix : List Byte) :
    suffixModel (crypt seed (prefixBytes ++ suffix)) suffix seed = suffix := by
  simp [suffixModel, crypt_twice, crypt_length]

theorem known_suffix_search_complete (seed : Seed) (prefixBytes suffix : List Byte) :
    seed ∈ recover (crypt seed (prefixBytes ++ suffix)) suffix := by
  apply matching_complete
  · exact every_16bit_seed_searched seed
  · exact true_seed_matches seed prefixBytes suffix

theorem returned_seed_matches_suffix (ciphertext suffix : List Byte) (seed : Seed)
    (found : seed ∈ recover ciphertext suffix) :
    suffixModel ciphertext suffix seed = suffix :=
  matching_sound _ _ _ _ found

theorem recovered_seed_iff_suffix_matches (ciphertext suffix : List Byte) (seed : Seed) :
    seed ∈ recover ciphertext suffix ↔ suffixModel ciphertext suffix seed = suffix := by
  constructor
  · exact returned_seed_matches_suffix ciphertext suffix seed
  · intro agrees
    apply matching_complete
    · exact every_16bit_seed_searched seed
    · exact agrees

theorem colliding_seeds_both_reported (ciphertext suffix : List Byte)
    (first second : Seed)
    (firstMatches : suffixModel ciphertext suffix first = suffix)
    (secondMatches : suffixModel ciphertext suffix second = suffix) :
    first ∈ recover ciphertext suffix ∧ second ∈ recover ciphertext suffix := by
  exact ⟨(recovered_seed_iff_suffix_matches ciphertext suffix first).mpr firstMatches,
    (recovered_seed_iff_suffix_matches ciphertext suffix second).mpr secondMatches⟩

theorem unique_seed_recovered_first (seed : Seed) (prefixBytes suffix : List Byte)
    (unique : ∀ other, other ∈ seeds →
      suffixModel (crypt seed (prefixBytes ++ suffix)) suffix other = suffix → other = seed) :
    (recover (crypt seed (prefixBytes ++ suffix)) suffix).head? = some seed := by
  apply unique_first_match
  · exact every_16bit_seed_searched seed
  · exact true_seed_matches seed prefixBytes suffix
  · exact unique

def token (timestamp : Nat) (length : Nat) : List Byte :=
  (List.range length).map (streamByte (BitVec.ofNat 32 timestamp))

def tokenSeeds (observed : List Byte) (now window : Nat) : List Nat :=
  matching (fun timestamp => token timestamp observed.length) observed
    (Cryptopals.TimestampSeed.candidates now window)

theorem token_length (timestamp length : Nat) : (token timestamp length).length = length := by
  simp [token]

theorem recent_token_detected (timestamp now window length : Nat)
    (recent : now - window ≤ timestamp ∧ timestamp ≤ now) :
    timestamp ∈ tokenSeeds (token timestamp length) now window := by
  apply matching_complete
  · exact (Cryptopals.TimestampSeed.candidate_bounds now window timestamp).mpr recent
  · rw [token_length]

theorem token_detection_sound (observed : List Byte) (now window timestamp : Nat)
    (found : timestamp ∈ tokenSeeds observed now window) :
    token timestamp observed.length = observed :=
  matching_sound (fun stamp => token stamp observed.length) observed
    (Cryptopals.TimestampSeed.candidates now window) timestamp found

def run : IO Unit := IO.println "MT stream: 65,536 seeds; verify the full known suffix and reset token."

end Cryptopals.MTStream
