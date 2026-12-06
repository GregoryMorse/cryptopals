import MerkleDamgard
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Count the two fault-predicate call sites in the source-shaped
125-bit search. A candidate with a known known of length `known` first
executes at most two tests per prior bit, four classifier tests, then at most
two tests per scalar bit in the victim. Rejected points and early returns
only reduce these counts. This charges calls, not the cost of constructing
points, hashing, or adding curve points. -/
namespace Cryptopals.Fault66FullWidthSourceCallBudget

def classifierHashes (known : Nat) : Nat := 2 * (known - 1) + 4
def victimHashes (bits : Nat) : Nat := 2 * (bits - 1)
def candidateHashes (bits known : Nat) : Nat :=
  classifierHashes known + victimHashes bits

def classifierAdds (known : Nat) : Nat := 2 * (known - 1) + 2
def victimAdds (bits : Nat) : Nat := 2 * (bits - 1)
def candidateAdds (bits known : Nat) : Nat :=
  classifierAdds known + victimAdds bits

theorem candidate_hash_cap (bits known : Nat)
    (hprefix : 1 ≤ known) (hstage : known + 2 ≤ bits) :
    candidateHashes bits known ≤ 4 * bits - 4 := by
  unfold candidateHashes classifierHashes victimHashes
  omega

theorem candidate_add_cap (bits known : Nat)
    (hprefix : 1 ≤ known) (hstage : known + 2 ≤ bits) :
    candidateAdds bits known ≤ 4 * bits - 6 := by
  unfold candidateAdds classifierAdds victimAdds
  omega

def scanHashes (bits : Nat) (prefixes : List Nat) : Nat :=
  (prefixes.map (candidateHashes bits)).sum

def scanAdds (bits : Nat) (prefixes : List Nat) : Nat :=
  (prefixes.map (candidateAdds bits)).sum

theorem scan_hash_cap (bits : Nat) (prefixes : List Nat)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ bits) :
    scanHashes bits prefixes ≤ prefixes.length * (4 * bits - 4) := by
  induction prefixes with
  | nil => simp [scanHashes]
  | cons known rest ih =>
      have h := valid known (by simp)
      have tail : ∀ p ∈ rest, 1 ≤ p ∧ p + 2 ≤ bits := by
        intro p hp
        exact valid p (by simp [hp])
      have hc := candidate_hash_cap bits known h.1 h.2
      have hsum := Nat.add_le_add hc (ih tail)
      simp only [scanHashes, List.map_cons, List.sum_cons,
        List.length_cons, Nat.succ_mul] at *
      omega

theorem scan_add_cap (bits : Nat) (prefixes : List Nat)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ bits) :
    scanAdds bits prefixes ≤ prefixes.length * (4 * bits - 6) := by
  induction prefixes with
  | nil => simp [scanAdds]
  | cons known rest ih =>
      have h := valid known (by simp)
      have tail : ∀ p ∈ rest, 1 ≤ p ∧ p + 2 ≤ bits := by
        intro p hp
        exact valid p (by simp [hp])
      have hc := candidate_add_cap bits known h.1 h.2
      have hsum := Nat.add_le_add hc (ih tail)
      simp only [scanAdds, List.map_cons, List.sum_cons,
        List.length_cons, Nat.succ_mul] at *
      omega

theorem full_width_scan_calls (prefixes : List Nat)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (candidates : prefixes.length ≤ 2 ^ 26 - 2) :
    scanHashes 125 prefixes ≤ 33285995552 ∧
    scanAdds 125 prefixes ≤ 33151777828 := by
  have hashes := scan_hash_cap 125 prefixes valid
  have adds := scan_add_cap 125 prefixes valid
  constructor
  · calc
      scanHashes 125 prefixes ≤ prefixes.length * (4 * 125 - 4) := hashes
      _ ≤ (2 ^ 26 - 2) * (4 * 125 - 4) :=
        Nat.mul_le_mul_right _ candidates
      _ = 33285995552 := by decide
  · calc
      scanAdds 125 prefixes ≤ prefixes.length * (4 * 125 - 6) := adds
      _ ≤ (2 ^ 26 - 2) * (4 * 125 - 6) :=
        Nat.mul_le_mul_right _ candidates
      _ = 33151777828 := by decide

theorem full_width_sha256_compression_round_ceiling
    (prefixes : List Nat)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (candidates : prefixes.length ≤ 2 ^ 26 - 2) :
    scanHashes 125 prefixes * (2 * 64) ≤ 4260607430656 := by
  have calls := (full_width_scan_calls prefixes valid candidates).1
  have scaled := Nat.mul_le_mul_right (2 * 64) calls
  simpa only using scaled

theorem sha256_padded_bytes_at_most_two_blocks (length : Nat)
    (h : length ≤ 67) :
    length + (Cryptopals.MerkleDamgard.glue true length).length ≤ 128 := by
  rw [Cryptopals.MerkleDamgard.glue_length]
  unfold Cryptopals.MerkleDamgard.zeroCount
  omega

theorem fault_payload_two_blocks
    (left right : List Cryptopals.FixedXor.Byte)
    (hl : left.length ≤ 33) (hr : right.length ≤ 33) :
    (left ++ [0] ++ right).length +
      (Cryptopals.MerkleDamgard.glue true
        (left ++ [0] ++ right).length).length ≤ 128 := by
  apply sha256_padded_bytes_at_most_two_blocks
  simp only [List.length_append, List.length_cons, List.length_nil]
  omega

theorem fault_payload_sha256_block_count
    (left right : List Cryptopals.FixedXor.Byte)
    (hl : left.length ≤ 33) (hr : right.length ≤ 33) :
    (Cryptopals.MerkleDamgard.paddedBlocks true
      (left ++ [0] ++ right)).length ≤ 2 := by
  have size := fault_payload_two_blocks left right hl hr
  simp only [Cryptopals.MerkleDamgard.paddedBlocks,
    Cryptopals.MerkleDamgard.blocks, List.length_map,
    List.length_range, List.length_append] at *
  omega

end Cryptopals.Fault66FullWidthSourceCallBudget
