import LZSSCache

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.LZSS

def PrefixMatch (input : List Byte) (start index length : Nat) : Prop :=
  ∀ offset < length, byteAt input (start + offset) = byteAt input (index + offset)

/-- The native while-loop, with the remaining bounded comparisons explicit. -/
def extendFrom (input : List Byte) (start index offset : Nat) : Nat → Nat
  | 0 => offset
  | fuel + 1 => if byteAt input (start + offset) = byteAt input (index + offset)
      then extendFrom input start index (offset + 1) fuel else offset

theorem extend_bounds (input : List Byte) (start index offset fuel : Nat) :
    offset ≤ extendFrom input start index offset fuel ∧
      extendFrom input start index offset fuel ≤ offset + fuel := by
  induction fuel generalizing offset with
  | zero => simp [extendFrom]
  | succ fuel ih =>
      simp only [extendFrom]
      split
      · have bounds := ih (offset + 1)
        omega
      · omega

theorem extend_preserves_prefix (input : List Byte) (start index offset fuel : Nat)
    (matched : PrefixMatch input start index offset) :
    PrefixMatch input start index (extendFrom input start index offset fuel) := by
  induction fuel generalizing offset with
  | zero => simpa [extendFrom] using matched
  | succ fuel ih =>
      simp only [extendFrom]
      split
      next equal =>
        apply ih (offset + 1)
        intro cursor within
        by_cases earlier : cursor < offset
        · exact matched cursor earlier
        · have same : cursor = offset := by omega
          simpa [same] using equal
      next => exact matched

theorem extend_first_mismatch (input : List Byte) (start index offset fuel : Nat)
    (stopped : extendFrom input start index offset fuel < offset + fuel) :
    byteAt input (start + extendFrom input start index offset fuel) ≠
      byteAt input (index + extendFrom input start index offset fuel) := by
  induction fuel generalizing offset with
  | zero => simp [extendFrom] at stopped
  | succ fuel ih =>
      by_cases equal : byteAt input (start + offset) = byteAt input (index + offset)
      · simp only [extendFrom, equal, ite_true] at stopped ⊢
        apply ih (offset + 1)
        omega
      · simp only [extendFrom, equal, ite_false]
        exact equal

def matchLimit (input : List Byte) (index : Nat) : Nat := min 255 (input.length - index)

def matchLength (input : List Byte) (start index : Nat) : Nat :=
  extendFrom input start index 3 (matchLimit input index - 3)

theorem triple_prefix (input : List Byte) (start index : Nat)
    (same : triple input start = triple input index) : PrefixMatch input start index 3 := by
  have first := congrArg Prod.fst same
  have second := congrArg (fun value : Triple => value.2.1) same
  have third := congrArg (fun value : Triple => value.2.2) same
  intro offset small
  have cases : offset = 0 ∨ offset = 1 ∨ offset = 2 := by omega
  rcases cases with rfl | rfl | rfl
  · simpa [triple] using first
  · simpa [triple] using second
  · simpa [triple] using third

theorem match_length_bounds (input : List Byte) (start index : Nat)
    (room : index + 3 ≤ input.length) :
    3 ≤ matchLength input start index ∧ matchLength input start index ≤ 255 ∧
      matchLength input start index ≤ input.length - index := by
  have bounds := extend_bounds input start index 3 (matchLimit input index - 3)
  have limit : 3 ≤ matchLimit input index := by unfold matchLimit; omega
  unfold matchLength matchLimit at *
  omega

theorem match_length_prefix (input : List Byte) (start index : Nat)
    (same : triple input start = triple input index) :
    PrefixMatch input start index (matchLength input start index) :=
  extend_preserves_prefix input start index 3 (matchLimit input index - 3)
    (triple_prefix input start index same)

theorem match_length_maximal (input : List Byte) (start index length : Nat)
    (room : index + 3 ≤ input.length) (within : length ≤ matchLimit input index)
    (matched : PrefixMatch input start index length) : length ≤ matchLength input start index := by
  by_cases bounded : length ≤ matchLength input start index
  · exact bounded
  · have small : matchLength input start index < length := by omega
    have limit : 3 ≤ matchLimit input index := by unfold matchLimit; omega
    have stopped : extendFrom input start index 3 (matchLimit input index - 3) <
        3 + (matchLimit input index - 3) := by change matchLength input start index < _; omega
    have mismatch := extend_first_mismatch input start index 3 (matchLimit input index - 3) stopped
    exact False.elim (mismatch (matched _ small))

structure Match where
  length : Nat
  distance : Nat
  deriving DecidableEq, Repr

def noMatch : Match := ⟨0, 0⟩

def matchAt (input : List Byte) (start index : Nat) : Match :=
  ⟨matchLength input start index, index - start⟩

def MatchValid (input : List Byte) (index : Nat) (found : Match) : Prop :=
  3 ≤ found.length ∧ found.length ≤ 255 ∧ found.length ≤ input.length - index ∧
    1 ≤ found.distance ∧ found.distance ≤ 255 ∧ found.distance ≤ index ∧
    PrefixMatch input (index - found.distance) index found.length

theorem match_at_valid (input : List Byte) (start index : Nat)
    (room : index + 3 ≤ input.length) (earlier : start < index)
    (near : index - start ≤ 255) (same : triple input start = triple input index) :
    MatchValid input index (matchAt input start index) := by
  have bounds := match_length_bounds input start index room
  have restored : index - (index - start) = start := by omega
  refine ⟨bounds.1, bounds.2.1, bounds.2.2, ?_, near, ?_, ?_⟩
  · simp only [matchAt]
    omega
  · simp only [matchAt]
    omega
  · simpa only [matchAt, restored] using match_length_prefix input start index same

end Cryptopals.LZSS
