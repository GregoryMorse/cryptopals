import Solution3_21

/-! Untempering by a finite XOR geometric series. Every bit-vector identity is
proved by the Lean kernel, without a native SAT certificate or cipher axiom. -/
namespace Cryptopals.MTClone
open Cryptopals.MersenneTwister

def power (f : Word → Word) : Nat → Word → Word
  | 0, value => value
  | count + 1, value => f (power f count value)

def undo (f : Word → Word) (value : Word) : Nat → Word
  | 0 => value
  | count + 1 => value ^^^ f (undo f value count)

def right (shift : Nat) (value : Word) : Word := value >>> shift
def left (shift : Nat) (mask value : Word) : Word := (value <<< shift) &&& mask

theorem right_linear (shift : Nat) (a b : Word) :
    right shift (a ^^^ b) = right shift a ^^^ right shift b := by
  exact BitVec.ushiftRight_xor_distrib a b shift

theorem and_xor (a b mask : Word) :
    (a ^^^ b) &&& mask = (a &&& mask) ^^^ (b &&& mask) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index bound
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_xor]
  cases a.getLsbD index <;> cases b.getLsbD index <;> cases mask.getLsbD index <;> decide

theorem left_linear (shift : Nat) (mask a b : Word) :
    left shift mask (a ^^^ b) = left shift mask a ^^^ left shift mask b := by
  unfold left
  rw [BitVec.shiftLeft_xor_distrib, and_xor]

theorem right_high_zero (count shift : Nat) (value : Word) (index : Nat)
    (high : 32 ≤ index + count * shift) :
    (power (right shift) count value).getLsbD index = false := by
  induction count generalizing index with
  | zero =>
      simp only [power, Nat.zero_mul, Nat.add_zero] at *
      exact BitVec.getLsbD_of_ge value index high
  | succ count ih =>
      simp only [power, right, BitVec.getLsbD_ushiftRight]
      apply ih
      simp only [Nat.succ_mul] at high
      omega

theorem left_low_zero (count shift : Nat) (mask value : Word) (index : Nat)
    (low : index < count * shift) :
    (power (left shift mask) count value).getLsbD index = false := by
  induction count generalizing index with
  | zero => simp at low
  | succ count ih =>
      simp only [power, left, BitVec.getLsbD_and, BitVec.getLsbD_shiftLeft]
      by_cases before : index < shift
      · simp [before]
      · have earlier : index - shift < count * shift := by
          simp only [Nat.succ_mul] at low
          omega
        rw [ih (index - shift) earlier]
        simp

theorem right_nilpotent (count shift : Nat) (value : Word)
    (enough : 32 ≤ count * shift) : power (right shift) count value = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index bound
  rw [right_high_zero count shift value index (by omega)]
  simp

theorem left_nilpotent (count shift : Nat) (mask value : Word)
    (enough : 32 ≤ count * shift) : power (left shift mask) count value = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index bound
  rw [left_low_zero count shift mask value index (by omega)]
  simp

theorem undo_linear_step (f : Word → Word)
    (linear : ∀ a b, f (a ^^^ b) = f a ^^^ f b) (value : Word) (count : Nat) :
    undo f (value ^^^ f value) count = value ^^^ power f (count + 1) value := by
  induction count with
  | zero => rfl
  | succ count ih =>
      simp only [undo, ih, linear, power]
      rw [BitVec.xor_assoc]
      rw [← BitVec.xor_assoc (f value) (f value)]
      simp

theorem undo_right_inverse (shift count : Nat) (value : Word)
    (enough : 32 ≤ (count + 1) * shift) :
    undo (right shift) (value ^^^ right shift value) count = value := by
  rw [undo_linear_step _ (right_linear shift), right_nilpotent _ _ _ enough]
  simp

theorem undo_left_inverse (shift count : Nat) (mask value : Word)
    (enough : 32 ≤ (count + 1) * shift) :
    undo (left shift mask) (value ^^^ left shift mask value) count = value := by
  rw [undo_linear_step _ (left_linear shift mask), left_nilpotent _ _ _ _ enough]
  simp

def untemper (value : Word) : Word :=
  let value := undo (right 18) value 2
  let value := undo (left 15 0xefc60000) value 3
  let value := undo (left 7 0x9d2c5680) value 5
  undo (right 11) value 3

theorem untemper_temper (value : Word) : untemper (temper value) = value := by
  unfold untemper temper
  change undo (right 11)
    (undo (left 7 0x9d2c5680)
      (undo (left 15 0xefc60000)
        (undo (right 18)
          ((value ^^^ right 11 value ^^^ left 7 0x9d2c5680 (value ^^^ right 11 value) ^^^
            left 15 0xefc60000 (value ^^^ right 11 value ^^^
              left 7 0x9d2c5680 (value ^^^ right 11 value))) ^^^
                right 18 (value ^^^ right 11 value ^^^ left 7 0x9d2c5680 (value ^^^ right 11 value) ^^^
                  left 15 0xefc60000 (value ^^^ right 11 value ^^^
                    left 7 0x9d2c5680 (value ^^^ right 11 value)))) 2) 3) 5) 3 = value
  rw [undo_right_inverse 18 2 _ (by decide),
    undo_left_inverse 15 3 _ _ (by decide),
    undo_left_inverse 7 5 _ _ (by decide),
    undo_right_inverse 11 3 _ (by decide)]

def capture (history : Window) : Window := history.map temper
def clone (observed : Window) : Window := observed.map untemper

theorem clone_capture (history : Window) : clone (capture history) = history := by
  apply Vector.ext
  intro index bound
  simp [clone, capture, untemper_temper]

theorem clone_predicts_future (history : Window) (count : Nat) :
    outputs (clone (capture history)) count = outputs history count := by
  rw [clone_capture]

def run : IO Unit := do
  let value : Word := 0x12345678
  IO.println s!"Untempered word: {(untemper (temper value)).toNat}"

end Cryptopals.MTClone
