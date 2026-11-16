import P256SignedSequence

set_option autoImplicit false

/-! An exact two-state automaton for the overlapping six-bit windows.
Only the 64 local window values are enumerated. Scalars and suffixes are
never enumerated. Zero digits propagate the boundary bit rather than
erasing it; this includes arbitrary leading and internal zero runs. -/
namespace Cryptopals.P256SignedCompatibility

open P256SignedSequence

def edge (incoming : Nat) (digit : Int) (outgoing : Nat) : Bool :=
  (List.range 64).any (fun window : Nat => decide
    (window / 32 = incoming ∧ window % 2 = outgoing ∧ P256Booth.signedWindow window = digit))

def nextBits (bits : List Nat) (digit : Int) : List Nat :=
  [0, 1].filter (fun outgoing => bits.any (fun incoming => edge incoming digit outgoing))

def applyWord : List Nat → List Int → List Nat
  | bits, [] => bits
  | bits, digit :: rest => applyWord (nextBits bits digit) rest

def Path : Nat → List Int → Nat → Prop
  | incoming, [], outgoing => incoming = outgoing
  | incoming, digit :: rest, outgoing =>
      ∃ boundary, edge incoming digit boundary = true ∧ Path boundary rest outgoing

def compatible (word : List Int) : Bool := decide (0 < (applyWord [0] word).length)

theorem edge_iff (incoming : Nat) (digit : Int) (outgoing : Nat) :
    edge incoming digit outgoing = true ↔ ∃ window < 64,
      window / 32 = incoming ∧ window % 2 = outgoing ∧ P256Booth.signedWindow window = digit := by
  simp [edge, List.any_eq_true]

theorem edge_incoming_bound (incoming : Nat) (digit : Int) (outgoing : Nat)
    (present : edge incoming digit outgoing = true) : incoming < 2 := by
  obtain ⟨window, small, first, _, _⟩ := (edge_iff _ _ _).1 present
  omega

theorem edge_outgoing_bound (incoming : Nat) (digit : Int) (outgoing : Nat)
    (present : edge incoming digit outgoing = true) : outgoing < 2 := by
  obtain ⟨window, _, _, last, _⟩ := (edge_iff _ _ _).1 present
  omega

theorem next_bits_membership (bits : List Nat) (digit : Int) (outgoing : Nat) :
    outgoing ∈ nextBits bits digit ↔ ∃ incoming ∈ bits, edge incoming digit outgoing = true := by
  simp only [nextBits, List.mem_filter, List.any_eq_true]
  constructor
  · exact fun member => member.2
  · intro witness
    obtain ⟨incoming, member, present⟩ := witness
    refine ⟨?_, incoming, member, present⟩
    have small := edge_outgoing_bound incoming digit outgoing present
    simp only [List.mem_cons]
    omega

theorem path_reaches (word : List Int) (bits : List Nat) (incoming outgoing : Nat)
    (initial : incoming ∈ bits) (path : Path incoming word outgoing) :
    outgoing ∈ applyWord bits word := by
  induction word generalizing bits incoming with
  | nil => exact path ▸ initial
  | cons digit rest ih =>
      obtain ⟨boundary, first, later⟩ := path
      exact ih (nextBits bits digit) boundary
        ((next_bits_membership bits digit boundary).2 ⟨incoming, initial, first⟩) later

theorem reached_has_path (word : List Int) (bits : List Nat) (outgoing : Nat)
    (member : outgoing ∈ applyWord bits word) :
    ∃ incoming ∈ bits, Path incoming word outgoing := by
  induction word generalizing bits with
  | nil => exact ⟨outgoing, member, rfl⟩
  | cons digit rest ih =>
      obtain ⟨boundary, reached, later⟩ := ih (nextBits bits digit) member
      obtain ⟨incoming, initial, first⟩ := (next_bits_membership bits digit boundary).1 reached
      exact ⟨incoming, initial, boundary, first, later⟩

theorem compatible_iff (word : List Int) :
    compatible word = true ↔ ∃ outgoing, Path 0 word outgoing := by
  rw [compatible, decide_eq_true_eq]
  constructor
  · intro positive
    cases shape : applyWord [0] word with
    | nil => simp only [shape, List.length_nil] at positive; omega
    | cons outgoing rest =>
        have member : outgoing ∈ applyWord [0] word := by rw [shape]; simp
        obtain ⟨incoming, initial, path⟩ := reached_has_path word [0] outgoing member
        have zero : incoming = 0 := by simpa only [List.mem_singleton] using initial
        exact ⟨outgoing, zero ▸ path⟩
  · rintro ⟨outgoing, path⟩
    have member := path_reaches word [0] 0 outgoing (by simp) path
    cases shape : applyWord [0] word with
    | nil => simp only [shape, List.not_mem_nil] at member
    | cons first rest => simp only [List.length_cons]; omega

theorem path_append (incoming : Nat) (left right : List Int) (outgoing : Nat) :
    Path incoming (left ++ right) outgoing ↔
      ∃ boundary, Path incoming left boundary ∧ Path boundary right outgoing := by
  induction left generalizing incoming with
  | nil => simp only [List.nil_append, Path]; simp
  | cons digit rest ih =>
      simp only [List.cons_append, Path, ih]
      constructor
      · rintro ⟨first, edge, boundary, leftPath, rightPath⟩
        exact ⟨boundary, ⟨first, edge, leftPath⟩, rightPath⟩
      · rintro ⟨boundary, ⟨first, edge, leftPath⟩, rightPath⟩
        exact ⟨first, edge, boundary, leftPath, rightPath⟩

theorem source_path (shifted count : Nat) :
    Path ((shifted / 32 ^ count) % 2) (digits shifted count) (shifted % 2) := by
  induction count with
  | zero => simp [digits, Path]
  | succ count ih =>
      let window := shifted / 32 ^ count % 64
      have quotient : shifted / 32 ^ (count + 1) = (shifted / 32 ^ count) / 32 := by
        rw [Nat.div_div_eq_div_mul, pow_succ]
      have first : window / 32 = shifted / 32 ^ (count + 1) % 2 := by
        rw [quotient]
        dsimp only [window]
        omega
      have last : window % 2 = (shifted / 32 ^ count) % 2 := by
        dsimp only [window]
        omega
      refine ⟨(shifted / 32 ^ count) % 2, ?_, ih⟩
      apply (edge_iff _ _ _).2
      exact ⟨window, Nat.mod_lt _ (by decide), first, last, rfl⟩

theorem complete_source_path (scalar : Nat) (within : scalar < 2 ^ 256) :
    Path 0 (digits (2 * scalar) 52) 0 := by
  have high : (2 * scalar) / 32 ^ 52 = 0 := Nat.div_eq_of_lt (by omega)
  have low : (2 * scalar) % 2 = 0 := by omega
  simpa only [high, Nat.zero_mod, low] using source_path (2 * scalar) 52

theorem zero_edge_preserves_zero (outgoing : Nat) (present : edge 0 0 outgoing = true) : outgoing = 0 := by
  obtain ⟨window, small, first, last, code⟩ := (edge_iff 0 0 outgoing).1 present
  have positiveHalf : window < 32 := by omega
  simp only [P256Booth.signedWindow, positiveHalf, ↓reduceIte] at code
  omega

theorem trim_preserves_path (word : List Int) (outgoing : Nat) (path : Path 0 word outgoing) :
    Path 0 (trimLeading word) outgoing := by
  induction word with
  | nil => exact path
  | cons digit rest ih =>
      by_cases zero : digit = 0
      · obtain ⟨boundary, first, later⟩ := path
        have boundaryZero : boundary = 0 := zero_edge_preserves_zero boundary (zero ▸ first)
        simp only [trimLeading, zero, ↓reduceIte]
        exact ih (boundaryZero ▸ later)
      · simpa only [trimLeading, zero, ↓reduceIte] using path

theorem visible_source_path (scalar : Nat) (within : scalar < 2 ^ 256) :
    Path 0 (visible scalar) 0 := trim_preserves_path _ _ (complete_source_path scalar within)

theorem visible_next_compatible (scalar : Nat) (within : scalar < 2 ^ 256)
    (known : List Int) (digit : Int) (rest : List Int)
    (word : visible scalar = known ++ digit :: rest) : compatible (known ++ [digit]) = true := by
  have complete := visible_source_path scalar within
  rw [word] at complete
  obtain ⟨boundary, first, afterDigit, next, _⟩ := (path_append 0 known (digit :: rest) 0).1 complete
  apply (compatible_iff _).2
  refine ⟨afterDigit, (path_append 0 known [digit] afterDigit).2 ⟨boundary, first, ?_⟩⟩
  exact ⟨afterDigit, next, rfl⟩

theorem next_bits_bound (bits : List Nat) (digit : Int) : (nextBits bits digit).length ≤ 2 := by
  exact List.length_filter_le _ _

theorem reachable_state_bound (word : List Int) (bits : List Nat) (small : bits.length ≤ 2) :
    (applyWord bits word).length ≤ 2 := by
  induction word generalizing bits with
  | nil => exact small
  | cons digit rest ih => exact ih _ (next_bits_bound bits digit)

theorem complete_state_bound (word : List Int) : (applyWord [0] word).length ≤ 2 :=
  reachable_state_bound word [0] (by decide)

end Cryptopals.P256SignedCompatibility
