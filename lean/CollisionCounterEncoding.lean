import Solution5_36
import FiniteCollisionSearch

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionCounterEncoding

abbrev Byte := Cryptopals.FixedXor.Byte

/-- The native backward-writing loop emits the low byte, shifts, and repeats. -/
def lowBytes : Nat → Nat → List Byte
  | 0, _ => []
  | width + 1, value => BitVec.ofNat 8 value :: lowBytes width (value / 256)

def fixedBytes (width value : Nat) : List Byte := (lowBytes width value).reverse

theorem fixed_bytes_length (width value : Nat) : (fixedBytes width value).length = width := by
  have lowLength : ∀ width value, (lowBytes width value).length = width := by
    intro width
    induction width with
    | zero => intro value; rfl
    | succ width ih => intro value; simp [lowBytes, ih]
  simpa [fixedBytes] using lowLength width value

theorem fixed_bytes_succ (width value : Nat) :
    fixedBytes (width + 1) value = fixedBytes width (value / 256) ++ [BitVec.ofNat 8 value] := by
  simp [fixedBytes, lowBytes]

theorem fixed_bytes_decode (width value : Nat) (fits : value < 256 ^ width) :
    Cryptopals.SRP.decodeInteger (fixedBytes width value) = value := by
  induction width generalizing value with
  | zero =>
      have zero : value = 0 := by simpa using fits
      simp [fixedBytes, lowBytes, Cryptopals.SRP.decodeInteger, zero]
  | succ width ih =>
      have smaller : value / 256 < 256 ^ width := by
        apply (Nat.div_lt_iff_lt_mul (by decide : 0 < 256)).mpr
        simpa [Nat.pow_succ] using fits
      rw [fixed_bytes_succ, Cryptopals.SRP.decodeInteger_append_digit, ih _ smaller]
      simp only [BitVec.toNat_ofNat]
      omega

theorem fixed_bytes_injective (width left right : Nat)
    (leftFits : left < 256 ^ width) (rightFits : right < 256 ^ width)
    (equal : fixedBytes width left = fixedBytes width right) : left = right := by
  have values := congrArg Cryptopals.SRP.decodeInteger equal
  simpa only [fixed_bytes_decode width left leftFits, fixed_bytes_decode width right rightFits] using values

def block (domain : Byte) (value : Nat) : List Byte := domain :: fixedBytes 15 value

def checkedBlock (domain : Byte) (value : Nat) : Option (List Byte) :=
  if value < 256 ^ 15 then some (block domain value) else none

theorem block_width (domain : Byte) (value : Nat) : (block domain value).length = 16 := by
  simp [block, fixed_bytes_length]

theorem block_domain (domain : Byte) (value : Nat) : (block domain value).head? = some domain := rfl

theorem checked_block_rejects (domain : Byte) (value : Nat) (outside : 256 ^ 15 ≤ value) :
    checkedBlock domain value = none := by simp [checkedBlock]; omega

theorem checked_block_valid (domain : Byte) (value : Nat) (fits : value < 256 ^ 15) :
    checkedBlock domain value = some (block domain value) := by simp [checkedBlock, fits]

theorem block_injective (domain : Byte) (left right : Nat)
    (leftFits : left < 256 ^ 15) (rightFits : right < 256 ^ 15)
    (equal : block domain left = block domain right) : left = right := by
  exact fixed_bytes_injective 15 left right leftFits rightFits (List.cons.inj equal).2

def candidates (domain : Byte) (states : Nat) : List (List Byte) :=
  (List.range (states + 1)).map (block domain)

theorem candidates_count (domain : Byte) (states : Nat) :
    (candidates domain states).length = states + 1 := by simp [candidates]

theorem candidates_width (domain : Byte) (states : Nat) :
    ∀ candidate ∈ candidates domain states, candidate.length = 16 := by
  intro candidate member
  obtain ⟨value, _, rfl⟩ := List.mem_map.mp member
  exact block_width domain value

theorem candidates_checked (domain : Byte) (states : Nat) (fits : states < 256 ^ 15) :
    ∀ value ∈ List.range (states + 1), checkedBlock domain value = some (block domain value) := by
  intro value member
  apply checked_block_valid
  have earlier := List.mem_range.mp member
  omega

theorem candidates_distinct (domain : Byte) (states : Nat) (fits : states < 256 ^ 15) :
    (candidates domain states).Nodup := by
  apply FiniteCollisionSearch.map_nodup_of_injective (block domain) (List.range (states + 1))
    List.nodup_range
  intro left leftIn right rightIn equal
  have leftBound := List.mem_range.mp leftIn
  have rightBound := List.mem_range.mp rightIn
  exact block_injective domain left right (by omega) (by omega) equal

theorem manual_state_space_fits (stateBytes : Nat) (small : stateBytes ≤ 2) :
    256 ^ stateBytes < 256 ^ 15 := by
  have bound := Nat.pow_le_pow_right (by decide : 1 ≤ 256) small
  have gap : (256 : Nat) ^ 2 < 256 ^ 15 := by decide +kernel
  exact lt_of_le_of_lt bound gap

theorem counter_search_completes {Output : Type} [Fintype Output] [DecidableEq Output]
    (compress : List Byte → Output) (domain : Byte)
    (fits : Fintype.card Output < 256 ^ 15) :
    ∃ pair,
      (FiniteCollisionSearch.scan compress [] (candidates domain (Fintype.card Output))).collision = some pair ∧
      (FiniteCollisionSearch.scan compress [] (candidates domain (Fintype.card Output))).calls ≤
        Fintype.card Output + 1 := by
  obtain ⟨pair, found, cost⟩ := FiniteCollisionSearch.pigeonhole_completion compress
    (candidates domain (Fintype.card Output)) (candidates_distinct domain _ fits)
    (by simp [candidates_count])
  exact ⟨pair, found, by simpa [candidates_count] using cost⟩

theorem manual_same_state_total {Output : Type} [Fintype Output] [DecidableEq Output]
    (compress : List Byte → Output) (domain : Byte)
    (fits : Fintype.card Output < 256 ^ 15) :
    ∃ left right,
      (FiniteCollisionSearch.scan compress [] (candidates domain (Fintype.card Output))).collision =
        some (left, right) ∧
      left ≠ right ∧ compress left = compress right ∧ left.length = 16 ∧ right.length = 16 ∧
      (FiniteCollisionSearch.scan compress [] (candidates domain (Fintype.card Output))).calls ≤
        Fintype.card Output + 1 := by
  obtain ⟨⟨left, right⟩, found, cost⟩ := counter_search_completes compress domain fits
  obtain ⟨different, equal, leftOrigin, rightIn⟩ := FiniteCollisionSearch.scan_sound compress []
    (candidates domain (Fintype.card Output)) (by simp) left right found
  have leftIn : left ∈ candidates domain (Fintype.card Output) := by simpa using leftOrigin
  exact ⟨left, right, found, different, equal, candidates_width domain _ left leftIn,
    candidates_width domain _ right rightIn, cost⟩

end Cryptopals.CollisionCounterEncoding
