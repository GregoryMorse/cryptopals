import P256SignedRecovery

set_option autoImplicit false

/-! Explicit upper schedules for finite compatibility and candidate
filtering. Edge predicates may short-circuit; charging all 64 windows is
conservative. The prices are arithmetic/control calls, not CPU cycles. -/
namespace Cryptopals.P256ControllerControlMeter

open P256SignedCandidateScan P256SignedCompatibility P256SignedRecovery

def applyWordWindows : List Nat → List Int → Nat
  | _, [] => 0
  | bits, digit :: rest => bits.length * 2 * 64 + applyWordWindows (nextBits bits digit) rest

theorem next_bits_at_most_two (bits : List Nat) (digit : Int) : (nextBits bits digit).length ≤ 2 := by
  exact (List.length_filter_le _ _).trans_eq (by decide)

theorem apply_word_window_bound (bits : List Nat) (word : List Int) (boundary : bits.length ≤ 2) :
    applyWordWindows bits word ≤ word.length * 256 := by
  induction word generalizing bits with
  | nil => exact Nat.zero_le _
  | cons digit rest ih =>
      have later := ih (nextBits bits digit) (next_bits_at_most_two bits digit)
      simp only [applyWordWindows, List.length_cons]
      nlinarith

def stageWindows (order : Nat) (known : List Int) (accumulator : Int) : Nat :=
  ((admissible order accumulator).map (fun digit => applyWordWindows [0] (known ++ [digit]))).sum

theorem label_list_window_bound (labels : List Int) (known : List Int) :
    (labels.map (fun digit => applyWordWindows [0] (known ++ [digit]))).sum ≤
      labels.length * (known.length + 1) * 256 := by
  induction labels with
  | nil => exact Nat.zero_le _
  | cons digit rest ih =>
      have current := apply_word_window_bound [0] (known ++ [digit]) (by decide)
      simp only [List.length_append, List.length_singleton] at current
      simp only [List.map_cons, List.sum_cons, List.length_cons]
      nlinarith

theorem stage_windows_bounded (order : Nat) (known : List Int) (accumulator : Int)
    (prefixSlots : known.length ≤ 52) : stageWindows order known accumulator ≤ 447744 := by
  have workBound := label_list_window_bound (admissible order accumulator) known
  have labelsBound := admissible_bound order accumulator
  unfold stageWindows
  nlinarith [Nat.mul_le_mul labelsBound (Nat.succ_le_succ prefixSlots)]

def lookupSteps (bits : List Bool) : Nat := bits.length + 7

def filteringSteps (candidates : List Int) (bits : List Bool) : Nat :=
  candidates.length * lookupSteps bits + candidates.length + 8

theorem filtering_steps_bounded (candidates : List Int) (bits : List Bool)
    (candidateSlots : candidates.length ≤ 33) (bitSlots : bits.length ≤ 33) :
    filteringSteps candidates bits ≤ 2048 := by
  unfold filteringSteps lookupSteps
  nlinarith [Nat.mul_le_mul candidateSlots (Nat.add_le_add_right bitSlots 7)]

def remainingStageSteps (known : List Int) : Nat :=
  33 * (known.length + 1) * 16 + 33 * known.length + 1024

theorem remaining_stage_steps_bounded (known : List Int) (prefixSlots : known.length ≤ 52) :
    remainingStageSteps known ≤ 32768 := by
  unfold remainingStageSteps
  omega

end Cryptopals.P256ControllerControlMeter
