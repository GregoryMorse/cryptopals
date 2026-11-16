import P256BoundedPattern
import P256StreamingRecovery

set_option autoImplicit false

/-! Concrete source state, label encodings and logical controller payload.
The source state is a counter, not an arbitrary type. Entropy/replies are
external input streams. These bounds are on retained data, not OS bytes or
an allocation theorem for the Lean/Python/C# runtime. -/
namespace Cryptopals.P256ProducerStorage

open P256CarryFault P256CurveParameters P256ManualXObservation P256SignedSequence
open P256SignedCandidateScan P256SignedRecovery

theorem alphabet_digit_bounds (accumulator digit : Int) (member : digit ∈ alphabet accumulator) :
    -16 ≤ digit ∧ digit ≤ 16 := by
  by_cases zero : accumulator = 0
  · subst accumulator
    have positive := (alphabet_initial_iff digit).1 member
    omega
  · exact (alphabet_later_iff accumulator digit zero).1 member

theorem stage_digit_bounds (order : Nat) (known : List Int) (accumulator digit : Int)
    (member : digit ∈ stageCandidates order known accumulator) : -16 ≤ digit ∧ digit ≤ 16 :=
  alphabet_digit_bounds accumulator digit
    ((admissible_membership order accumulator digit).1 ((stage_candidates_membership _ _ _ _).1 member).1).1

theorem label_encoding_six_bits (digit : Int) (bounded : -16 ≤ digit ∧ digit ≤ 16) :
    (digit + 16).toNat < 64 ∧ ((digit + 16).toNat : Int) - 16 = digit := by omega

theorem step_preserves_bounded_word {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state nextState : S) (known nextKnown : List Int) (accumulator nextValue : Int)
    (bounded : Bounded known)
    (advanced : (step order budget source check state known accumulator).decision = .proceed nextState nextKnown nextValue) :
    Bounded nextKnown := by
  obtain ⟨digit, member, _, word, _⟩ := step_proceed_shape order budget source check state known accumulator
    nextState nextKnown nextValue advanced
  have initial := ((scan_membership (fun current => source current known) budget state
    (stageCandidates order known accumulator) digit).1 member).1
  rw [word]
  intro value present
  rcases List.mem_append.mp present with before | last
  · exact bounded value before
  · have same := List.mem_singleton.mp last
    subst value
    exact stage_digit_bounds order known accumulator digit initial

def SafePrefixes {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool) : Nat → S → List Int → Int → Prop
  | 0, _, _, _ => True
  | fuel + 1, state, known, accumulator =>
      known.length ≤ 52 ∧ Bounded known ∧
      match (step order budget source check state known accumulator).decision with
      | .stop _ => True
      | .proceed nextState nextKnown nextValue => SafePrefixes order budget source check fuel nextState nextKnown nextValue

theorem run_prefixes_safe {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (fuel : Nat) (state : S) (known : List Int) (accumulator : Int)
    (slots : known.length + fuel ≤ 52) (bounded : Bounded known) :
    SafePrefixes order budget source check fuel state known accumulator := by
  induction fuel generalizing state known accumulator with
  | zero => trivial
  | succ fuel ih =>
      refine ⟨by omega, bounded, ?_⟩
      split
      · trivial
      · rename_i nextState nextKnown nextValue advanced
        apply ih nextState nextKnown nextValue
        · have length := step_proceed_length order budget source check state known accumulator nextState nextKnown nextValue advanced
          omega
        · exact step_preserves_bounded_word order budget source check state nextState known nextKnown accumulator nextValue bounded advanced

theorem initial_prefixes_safe {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool) (state : S) :
    SafePrefixes order budget source check 52 state [] 0 :=
  run_prefixes_safe order budget source check 52 state [] 0 (by decide) (by simp [Bounded])

theorem evaluate_magnitude (word : List Int) (bounded : Bounded word) (accumulator : Int) :
    |evaluate accumulator word| + 1 ≤ (32 : Int) ^ word.length * (|accumulator| + 1) := by
  induction word generalizing accumulator with
  | nil => simp only [evaluate, List.length_nil, pow_zero, one_mul]; exact le_rfl
  | cons digit rest ih =>
      have digitBound := bounded_head digit rest bounded
      have digitAbs : |digit| ≤ 16 := abs_le.mpr digitBound
      have stepAbs := abs_add (32 * accumulator) digit
      have scaled : |(32 : Int) * accumulator| = 32 * |accumulator| := by rw [abs_mul]; norm_num
      rw [scaled] at stepAbs
      calc
        _ ≤ (32 : Int) ^ rest.length * (|32 * accumulator + digit| + 1) :=
          ih (bounded_tail digit rest bounded) (32 * accumulator + digit)
        _ ≤ (32 : Int) ^ rest.length * (32 * (|accumulator| + 1)) :=
          mul_le_mul_of_nonneg_left (by omega) (by positivity)
        _ = _ := by simp only [List.length_cons, pow_succ]; ring

theorem initial_evaluate_magnitude (word : List Int) (bounded : Bounded word) :
    |evaluate 0 word| < (32 : Int) ^ word.length := by
  have bound := evaluate_magnitude word bounded 0
  simp only [abs_zero, zero_add, mul_one] at bound
  omega

theorem prefix_260_bit_magnitude (word : List Int) (bounded : Bounded word) (slots : word.length ≤ 52) :
    |evaluate 0 word| < (2 : Int) ^ 260 := by
  have powerBound : (32 : Int) ^ word.length ≤ (32 : Int) ^ 52 := by gcongr
  have exactPower : (32 : Int) ^ 52 = (2 : Int) ^ 260 := by norm_num
  exact (initial_evaluate_magnitude word bounded).trans_le (exactPower ▸ powerBound)

theorem scan_counter_exact (mode : Mode) (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (known : List Int)
    (fuel state : Nat) (candidates : List Int) :
    (scan (fun current => P256BoundedPattern.source mode seeds reply current known) fuel state candidates).state =
      state + (scan (fun current => P256BoundedPattern.source mode seeds reply current known) fuel state candidates).observations.length := by
  induction fuel generalizing state candidates with
  | zero => simp only [scan, List.length_nil, Nat.add_zero]
  | succ fuel ih =>
      by_cases short : candidates.length ≤ 1
      · simp only [scan, short, ↓reduceIte, List.length_nil, Nat.add_zero]
      · simp only [scan, short, ↓reduceIte, List.length_cons]
        rw [ih, P256BoundedPattern.source_counter]
        omega

theorem streaming_scan_counter_bound (mode : Mode) (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (known : List Int)
    (fuel state : Nat) (candidates : List Int) :
    (P256StreamingRecovery.scan (fun current => P256BoundedPattern.source mode seeds reply current known)
      fuel state candidates).state ≤ state + fuel := by
  rw [P256StreamingRecovery.scan_exact, scan_counter_exact]
  exact Nat.add_le_add_left (scan_observation_bound _ fuel state candidates) state

def controllerPayload (known candidates : List Int) (packet : P256BoundedPattern.Packet) : Nat :=
  6 * known.length + 6 * candidates.length + packet.bits.length + 2 + 3 * 64

theorem controller_payload_bound (known candidates : List Int) (packet : P256BoundedPattern.Packet)
    (prefixSlots : known.length ≤ 52) (candidateSlots : candidates.length ≤ 33)
    (bitSlots : packet.bits.length ≤ 33) : controllerPayload known candidates packet ≤ 737 := by
  unfold controllerPayload
  omega

theorem configured_counter_fits_64 (block : Nat) (bounded : block ≤ 2 ^ 32)
    (counter : Nat) (within : counter ≤ 53 * (block * 140)) : counter < 2 ^ 64 := by
  nlinarith

end Cryptopals.P256ProducerStorage
