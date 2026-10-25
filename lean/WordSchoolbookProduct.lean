import WordMultiplyAccumulate

set_option autoImplicit false

/-! The low-to-high product-row schedule. Each row finalizes its low word,
shifts the remaining window and appends the full high word. This is the
unrolled internal multiplier's 4-by-4 schedule, generalized to arbitrary
positive widths. No truncation or successful trace is a premise. -/
namespace Cryptopals.WordSchoolbookProduct

def pack (radix : Nat) : List Nat → Nat
  | [] => 0
  | word :: rest => word + radix * pack radix rest

def Bounded (radix : Nat) (words : List Nat) : Prop := ∀ word ∈ words, word < radix

structure Row where
  words : List Nat
  carry : Nat

def row (radix digit : Nat) : List Nat → List Nat → Nat → Row
  | right :: remaining, current :: window, incoming =>
      let step := WordMultiplyAccumulate.mac radix digit right current incoming
      let later := row radix digit remaining window step.2
      ⟨step.1 :: later.words, later.carry⟩
  | _, _, incoming => ⟨[], incoming⟩

def loop (radix : Nat) (right : List Nat) : List Nat → List Nat → List Nat
  | [], window => window
  | digit :: remaining, window =>
      let current := row radix digit right window 0
      current.words.headD 0 :: loop radix right remaining (current.words.tail ++ [current.carry])

def multiply (radix : Nat) (left right : List Nat) : List Nat :=
  if right = [] then List.replicate left.length 0 else loop radix right left (List.replicate right.length 0)

theorem pack_append (radix : Nat) (left right : List Nat) :
    pack radix (left ++ right) = pack radix left + radix ^ left.length * pack radix right := by
  induction left with
  | nil => simp only [List.nil_append, pack, List.length_nil, pow_zero, one_mul, Nat.zero_add]
  | cons word rest ih => simp only [List.cons_append, pack, List.length_cons, ih, pow_succ]; ring

theorem pack_head_tail (radix : Nat) (words : List Nat) :
    pack radix words = words.headD 0 + radix * pack radix words.tail := by
  cases words <;> simp [pack]

theorem pack_replicate_zero (radix count : Nat) : pack radix (List.replicate count 0) = 0 := by
  induction count with
  | zero => rfl
  | succ count ih => simp only [List.replicate_succ, pack, ih, mul_zero, Nat.add_zero]

theorem row_contract (radix digit : Nat) (right window : List Nat) (incoming : Nat)
    (positive : 0 < radix) (digitBound : digit < radix) (rightBound : Bounded radix right)
    (windowBound : Bounded radix window) (lengths : right.length = window.length) (carryBound : incoming < radix) :
    (row radix digit right window incoming).words.length = right.length ∧
      Bounded radix (row radix digit right window incoming).words ∧
      (row radix digit right window incoming).carry < radix ∧
      pack radix (row radix digit right window incoming).words +
        radix ^ right.length * (row radix digit right window incoming).carry =
        digit * pack radix right + pack radix window + incoming := by
  induction right generalizing window incoming with
  | nil =>
      have empty : window = [] := List.length_eq_zero_iff.1 (by simpa only [List.length_nil] using lengths.symm)
      subst window
      exact ⟨rfl, by simp [Bounded, row], carryBound, by simp [row, pack]⟩
  | cons word remaining ih =>
      cases window with
      | nil => simp only [List.length_cons, List.length_nil] at lengths; omega
      | cons current rest =>
          have wordBound := rightBound word (by simp)
          have currentBound := windowBound current (by simp)
          have nextBounds := WordMultiplyAccumulate.mac_bounds radix digit word current incoming positive
          have nextLaw := WordMultiplyAccumulate.mac_identity radix digit word current incoming positive
            digitBound wordBound currentBound carryBound
          have tail := ih rest (WordMultiplyAccumulate.mac radix digit word current incoming).2
            (fun value member => rightBound value (by simp [member]))
            (fun value member => windowBound value (by simp [member])) (by simpa using lengths) nextBounds.2
          refine ⟨congrArg Nat.succ tail.1, ?_, tail.2.2.1, ?_⟩
          · intro value member
            simp only [row, List.mem_cons] at member
            rcases member with rfl | later
            · exact nextBounds.1
            · exact tail.2.1 value later
          · change (WordMultiplyAccumulate.mac radix digit word current incoming).1 +
              radix * pack radix (row radix digit remaining rest (WordMultiplyAccumulate.mac radix digit word current incoming).2).words +
              radix ^ (remaining.length + 1) * (row radix digit remaining rest (WordMultiplyAccumulate.mac radix digit word current incoming).2).carry =
              digit * (word + radix * pack radix remaining) + (current + radix * pack radix rest) + incoming
            rw [pow_succ]
            nlinarith [congrArg (fun value => radix * value) tail.2.2.2]

theorem row_shift (radix digit : Nat) (right window : List Nat)
    (positive : 0 < radix) (width : 0 < right.length) (digitBound : digit < radix)
    (rightBound : Bounded radix right) (windowBound : Bounded radix window) (lengths : right.length = window.length) :
    let current := row radix digit right window 0
    (current.words.tail ++ [current.carry]).length = right.length ∧
      Bounded radix (current.words.tail ++ [current.carry]) ∧ current.words.headD 0 < radix ∧
      current.words.headD 0 + radix * pack radix (current.words.tail ++ [current.carry]) =
        digit * pack radix right + pack radix window := by
  dsimp only
  have result := row_contract radix digit right window 0 positive digitBound rightBound windowBound lengths positive
  let current := row radix digit right window 0
  have currentLength : current.words.length = right.length := result.1
  have tailLength : current.words.tail.length + 1 = right.length := by rw [List.length_tail, currentLength]; omega
  have nonempty : current.words ≠ [] := by intro empty; simp only [empty, List.length_nil] at currentLength; omega
  refine ⟨by simp only [List.length_append, List.length_singleton]; exact tailLength, ?_, ?_, ?_⟩
  · intro word member
    rcases List.mem_append.1 member with tail | last
    · exact result.2.1 word (List.mem_of_mem_tail tail)
    · have same : word = current.carry := by simpa only [List.mem_singleton] using last
      exact same ▸ result.2.2.1
  · cases wordsEq : current.words with
    | nil => exact (nonempty wordsEq).elim
    | cons first rest =>
        have member : first ∈ current.words := by rw [wordsEq]; simp
        simpa only [wordsEq, List.headD_cons] using result.2.1 first member
  · have weighted : radix * radix ^ current.words.tail.length = radix ^ right.length := by
      rw [Nat.mul_comm, ← pow_succ, tailLength]
    have packed := pack_head_tail radix current.words
    rw [pack_append, pack, pack, mul_zero, Nat.add_zero]
    nlinarith [result.2.2.2]

theorem loop_contract (radix : Nat) (left right window : List Nat)
    (positive : 0 < radix) (width : 0 < right.length)
    (leftBound : Bounded radix left) (rightBound : Bounded radix right)
    (windowBound : Bounded radix window) (lengths : window.length = right.length) :
    (loop radix right left window).length = left.length + right.length ∧
      Bounded radix (loop radix right left window) ∧
      pack radix (loop radix right left window) = pack radix left * pack radix right + pack radix window := by
  induction left generalizing window with
  | nil => exact ⟨by simpa only [loop, List.length_nil, Nat.zero_add] using lengths,
      windowBound, by simp only [loop, pack, zero_mul, Nat.zero_add]⟩
  | cons digit remaining ih =>
      have shifted := row_shift radix digit right window positive width (leftBound digit (by simp))
        rightBound windowBound lengths.symm
      have later := ih _ (fun word member => leftBound word (by simp [member])) shifted.2.1 shifted.1
      refine ⟨by simp only [loop, List.length_cons, later.1, Nat.add_assoc, Nat.add_comm], ?_, ?_⟩
      · intro word member
        simp only [loop, List.mem_cons] at member
        rcases member with rfl | member
        · exact shifted.2.2.1
        · exact later.2.1 word member
      · change (row radix digit right window 0).words.headD 0 +
          radix * pack radix (loop radix right remaining ((row radix digit right window 0).words.tail ++ [(row radix digit right window 0).carry])) = _
        rw [later.2.2, pack]
        nlinarith [shifted.2.2.2]

theorem multiply_contract (radix : Nat) (left right : List Nat) (positive : 0 < radix)
    (leftBound : Bounded radix left) (rightBound : Bounded radix right) :
    (multiply radix left right).length = left.length + right.length ∧
      Bounded radix (multiply radix left right) ∧
      pack radix (multiply radix left right) = pack radix left * pack radix right := by
  by_cases empty : right = []
  · subst right
    simp only [multiply, ↓reduceIte, List.length_replicate, List.length_nil, Nat.add_zero,
      pack_replicate_zero, pack, mul_zero, and_true, true_and]
    intro word member
    have zero : word = 0 := (List.mem_replicate.1 member).2
    exact zero ▸ positive
  · rw [multiply, ite_eq_right empty]
    have width : 0 < right.length := List.length_pos_iff.2 empty
    have zeroBound : Bounded radix (List.replicate right.length 0) := by
      intro word member
      have zero : word = 0 := (List.mem_replicate.1 member).2
      exact zero ▸ positive
    have computed := loop_contract radix left right _ positive width leftBound rightBound zeroBound (List.length_replicate ..)
    simpa only [pack_replicate_zero, Nat.add_zero] using computed

end Cryptopals.WordSchoolbookProduct
