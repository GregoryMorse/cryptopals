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

theorem true_prefix_representative_index (scalar : Nat) (canonical : scalar < order)
    (known : List Int) (digit : Int) (rest : List Int)
    (word : visible scalar = known ++ digit :: rest) :
    ∃ index < 104, ∃ sample,
      P256BoundedPattern.representative known digit index = some sample ∧
      (visible sample).take (known.length + 1) = known ++ [digit] ∧
      (visible sample).length = known.length + 1 + rest.length := by
  have shape : visible scalar = (known ++ [digit]) ++ rest := by
    simpa only [List.append_assoc, List.singleton_append] using word
  obtain ⟨boundary, certificate⟩ := P256RepresentativeCoverage.every_true_prefix_minimum order scalar canonical
    (canonical.trans_le order_width.2) (known ++ [digit]) rest (by simp) shape
  let index := 2 * rest.length + boundary
  let value := P256RepresentativeCoverage.minimumValue (evaluate 0 (known ++ [digit])) boundary rest.length
  have indexBound : index < 104 := by
    have bit := certificate.bit
    have remaining := certificate.remaining
    dsimp only [index]
    omega
  have remainder : index % 2 = boundary := by have bit := certificate.bit; dsimp only [index]; omega
  have quotient : index / 2 = rest.length := by have bit := certificate.bit; dsimp only [index]; omega
  have numericPrefix : extend (evaluate 0 known) digit = evaluate 0 (known ++ [digit]) :=
    (P256SignedPathValue.evaluate_snoc known digit).symm
  have nonnegative : 0 ≤ value := certificate.nonnegative
  have canonicalValue : value.toNat < order := certificate.canonical
  have belowOrder : value < (order : Int) := by omega
  have headEq : (visible value.toNat).take (known.length + 1) = known ++ [digit] := by
    simpa only [List.length_append, List.length_singleton] using certificate.headEq
  have tested : ((visible value.toNat).take (known.length + 1) == known ++ [digit]) = true := beq_iff_eq.mpr headEq
  have returned : P256BoundedPattern.representative known digit index = some value.toNat := by
    dsimp only [P256BoundedPattern.representative]
    rw [remainder, quotient, numericPrefix]
    change (if 0 ≤ value ∧ value < (order : Int) then
      if (visible value.toNat).take (known.length + 1) == known ++ [digit] then some value.toNat else none
      else none) = some value.toNat
    rw [ite_eq_left ⟨nonnegative, belowOrder⟩, ite_eq_left tested]
  have sampleLength : (visible value.toNat).length = known.length + 1 + rest.length := by
    rw [certificate.sourceWord, P256RepresentativeCoverage.completion_length]
    simp only [List.length_append, List.length_singleton]
  exact ⟨index, indexBound, value.toNat, returned, headEq, sampleLength⟩

theorem true_prefix_has_representative (scalar : Nat) (canonical : scalar < order)
    (known : List Int) (digit : Int) (rest : List Int)
    (word : visible scalar = known ++ digit :: rest) :
    ∃ sample ∈ P256BoundedPattern.representatives known digit,
      (visible sample).take (known.length + 1) = known ++ [digit] := by
  obtain ⟨index, bound, sample, returned, headEq, _⟩ :=
    true_prefix_representative_index scalar canonical known digit rest word
  exact ⟨sample, List.mem_filterMap.mpr ⟨index, List.mem_range.mpr bound, returned⟩, headEq⟩

theorem nonfinal_true_prefix_has_target (scalar : Nat) (canonical : scalar < order)
    (known : List Int) (digit : Int) (rest : List Int) (nonempty : rest ≠ [])
    (word : visible scalar = known ++ digit :: rest) :
    ∃ sample ∈ P256BoundedPattern.targetRepresentatives known digit,
      (visible sample).take (known.length + 1) = known ++ [digit] := by
  obtain ⟨index, bound, sample, returned, headEq, sampleLength⟩ :=
    true_prefix_representative_index scalar canonical known digit rest word
  have positive : 0 < rest.length := by
    by_contra notPositive
    exact nonempty (List.length_eq_zero_iff.mp (by omega))
  have proper : known.length + 1 < (visible sample).length := by omega
  refine ⟨sample, List.mem_filterMap.mpr ⟨index, List.mem_range.mpr bound, ?_⟩, headEq⟩
  simp only [P256BoundedPattern.targetRepresentative, returned, ite_eq_left proper]

theorem empty_family_excludes_true_prefix (known : List Int) (digit : Int)
    (empty : P256BoundedPattern.representatives known digit = []) (scalar : Nat)
    (canonical : scalar < order) (rest : List Int) : visible scalar ≠ known ++ digit :: rest := by
  intro word
  obtain ⟨sample, member, _⟩ := true_prefix_has_representative scalar canonical known digit rest word
  rw [empty] at member
  exact List.not_mem_nil member

theorem carried_first_label_regression : 496 ∈ P256BoundedPattern.representatives [] 16 := by
  apply List.mem_filterMap.mpr
  refine ⟨3, by decide, ?_⟩
  decide +kernel

theorem empty_target_family_excludes_nonfinal_prefix (known : List Int) (digit : Int)
    (empty : P256BoundedPattern.targetRepresentatives known digit = []) (scalar : Nat)
    (canonical : scalar < order) (rest : List Int) (nonempty : rest ≠ []) :
    visible scalar ≠ known ++ digit :: rest := by
  intro word
  obtain ⟨sample, member, _⟩ := nonfinal_true_prefix_has_target scalar canonical known digit rest nonempty word
  rw [empty] at member
  exact List.not_mem_nil member

theorem carried_target_regression : 496 ∈ P256BoundedPattern.targetRepresentatives [] 16 := by
  apply List.mem_filterMap.mpr
  refine ⟨3, by decide, ?_⟩
  decide +kernel

theorem completed_one_is_not_target : 1 ∉ P256BoundedPattern.targetRepresentatives [] 1 := by
  intro member
  have proper := P256BoundedPattern.target_representatives_nonfinal [] 1 1 member
  have word : visible 1 = [1] := by decide +kernel
  rw [word] at proper
  norm_num at proper

theorem queried_true_prefix_has_target (scalar : Nat) (canonical : scalar < order)
    (check : Nat → Bool) (accepts : check scalar = true)
    (known : List Int) (digit : Int) (rest : List Int)
    (word : visible scalar = known ++ digit :: rest)
    (included : digit ∈ stageCandidates order known (evaluate 0 known))
    (absent : (findPublic check (evaluate 0 known)
      (stageCandidates order known (evaluate 0 known))).key = none) :
    ∃ sample ∈ P256BoundedPattern.targetRepresentatives known digit,
      (visible sample).take (known.length + 1) = known ++ [digit] := by
  apply nonfinal_true_prefix_has_target scalar canonical known digit rest ?_ word
  intro empty
  have numeric := visible_value scalar (canonical.trans_le order_width.2)
  have shape : visible scalar = known ++ [digit] := by simpa only [empty] using word
  rw [shape, P256SignedPathValue.evaluate_snoc] at numeric
  change extend (evaluate 0 known) digit = (scalar : Int) at numeric
  have exactNat : (extend (evaluate 0 known) digit).toNat = scalar := by rw [numeric]; rfl
  have rejected := (find_public_none_iff check (evaluate 0 known) _).1 absent digit included
  rw [exactNat, accepts] at rejected
  cases rejected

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
      have stepAbs := abs_add_le (32 * accumulator) digit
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
  have powerBound : (32 : Int) ^ word.length ≤ (32 : Int) ^ 52 := by gcongr; norm_num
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
  rw [P256StreamingRecovery.scan_exact]
  change (scan (fun current => P256BoundedPattern.source mode seeds reply current known) fuel state candidates).state ≤ _
  rw [scan_counter_exact]
  exact Nat.add_le_add_left (scan_observation_bound _ fuel state candidates) state

theorem step_proceed_counter_bound (mode : Mode) (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (order budget : Nat) (check : Nat → Bool)
    (state nextState : Nat) (known nextKnown : List Int) (accumulator nextValue : Int)
    (advanced : (step order budget (P256BoundedPattern.source mode seeds reply) check state known accumulator).decision =
      .proceed nextState nextKnown nextValue) : nextState ≤ state + budget := by
  obtain ⟨_, _, same, _, _⟩ := step_proceed_shape order budget (P256BoundedPattern.source mode seeds reply)
    check state known accumulator nextState nextKnown nextValue advanced
  rw [same]
  change (scan (fun current => P256BoundedPattern.source mode seeds reply current known) budget state
    (stageCandidates order known accumulator)).state ≤ _
  rw [scan_counter_exact]
  exact Nat.add_le_add_left (scan_observation_bound _ budget state _) state

def CounterSafe (mode : Mode) (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (order budget : Nat) (check : Nat → Bool)
    (cap : Nat) : Nat → Nat → List Int → Int → Prop
  | 0, _, _, _ => True
  | fuel + 1, state, known, accumulator =>
      state + budget ≤ cap ∧
      match (step order budget (P256BoundedPattern.source mode seeds reply) check state known accumulator).decision with
      | .stop _ => True
      | .proceed nextState nextKnown nextValue =>
          CounterSafe mode seeds reply order budget check cap fuel nextState nextKnown nextValue

theorem run_counters_safe (mode : Mode) (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (order budget : Nat) (check : Nat → Bool)
    (cap fuel state : Nat) (known : List Int) (accumulator : Int)
    (room : state + fuel * budget ≤ cap) :
    CounterSafe mode seeds reply order budget check cap fuel state known accumulator := by
  induction fuel generalizing state known accumulator with
  | zero => trivial
  | succ fuel ih =>
      refine ⟨by nlinarith, ?_⟩
      split
      · trivial
      · rename_i nextState nextKnown nextValue advanced
        have progress := step_proceed_counter_bound mode seeds reply order budget check state nextState
          known nextKnown accumulator nextValue advanced
        exact ih nextState nextKnown nextValue (by nlinarith)

theorem initial_counters_safe (mode : Mode) (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (order budget : Nat) (check : Nat → Bool) :
    CounterSafe mode seeds reply order budget check (52 * budget) 52 0 [] 0 :=
  run_counters_safe mode seeds reply order budget check (52 * budget) 52 0 [] 0 (by omega)

theorem aligned_prefix_magnitude (known : List Int) (digit : Int) (shift : Nat)
    (bounded : Bounded known) (digitBound : -16 ≤ digit ∧ digit ≤ 16)
    (slots : known.length ≤ 52) (shiftBound : shift < 52) :
    |extend (evaluate 0 known) digit * (32 : Int) ^ shift| < (2 : Int) ^ 520 := by
  have allDigits : Bounded (known ++ [digit]) := by
    intro value member
    rcases List.mem_append.mp member with before | last
    · exact bounded value before
    · simpa only [List.mem_singleton.mp last] using digitBound
  have extended : evaluate 0 (known ++ [digit]) = extend (evaluate 0 known) digit := by
    rw [evaluate_append]
    rfl
  have prefixBound := initial_evaluate_magnitude (known ++ [digit]) allDigits
  rw [extended] at prefixBound
  have prefixPower : (32 : Int) ^ (known ++ [digit]).length ≤ (32 : Int) ^ 53 := by
    have length : (known ++ [digit]).length ≤ 53 := by simp only [List.length_append, List.length_singleton]; omega
    gcongr; norm_num
  have shiftPower : (32 : Int) ^ shift ≤ (32 : Int) ^ 51 := by
    have smaller : shift ≤ 51 := by omega
    gcongr; norm_num
  rw [abs_mul, abs_of_nonneg (by positivity : (0 : Int) ≤ 32 ^ shift)]
  calc
    _ ≤ |extend (evaluate 0 known) digit| * (32 : Int) ^ 51 :=
      mul_le_mul_of_nonneg_left shiftPower (abs_nonneg _)
    _ < (32 : Int) ^ 53 * (32 : Int) ^ 51 :=
      mul_lt_mul_of_pos_right (prefixBound.trans_le prefixPower) (by positivity)
    _ = _ := by norm_num

theorem minimum_completion_521_bit_magnitude (known : List Int) (digit : Int) (index : Nat)
    (bounded : Bounded known) (digitBound : -16 ≤ digit ∧ digit ≤ 16)
    (slots : known.length ≤ 52) (indexBound : index < 104) :
    |P256RepresentativeCoverage.minimumValue (extend (evaluate 0 known) digit)
      (index % 2) (index / 2)| < (2 : Int) ^ 521 := by
  have shiftBound : index / 2 < 52 := by omega
  cases remaining : index / 2 with
  | zero =>
      have centre := aligned_prefix_magnitude known digit 0 bounded digitBound slots (by decide)
      simp only [pow_zero, mul_one] at centre
      simpa only [remaining, P256RepresentativeCoverage.minimumValue] using
        centre.trans_le (by norm_num : (2 : Int) ^ 520 ≤ 2 ^ 521)
  | succ count =>
      have centre := aligned_prefix_magnitude known digit (count + 1) bounded digitBound slots (by omega)
      have bit : ((index % 2 : Nat) : Int) ≤ 1 := by omega
      have countBound : count ≤ 51 := by omega
      have powerBound : (32 : Int) ^ count ≤ (32 : Int) ^ 51 := by gcongr; norm_num
      have adjustment : |16 * ((index % 2 : Nat) : Int) * (32 : Int) ^ count| < (2 : Int) ^ 520 := by
        rw [abs_of_nonneg (by positivity)]
        calc
          _ ≤ 16 * (32 : Int) ^ count := mul_le_mul_of_nonneg_right (by omega) (by positivity)
          _ ≤ 16 * (32 : Int) ^ 51 := mul_le_mul_of_nonneg_left powerBound (by norm_num)
          _ < _ := by norm_num
      rw [P256RepresentativeCoverage.minimumValue]
      have triangle := abs_add_le (extend (evaluate 0 known) digit * (32 : Int) ^ (count + 1))
        (-(16 * ((index % 2 : Nat) : Int) * (32 : Int) ^ count))
      rw [abs_neg] at triangle
      have twice : (2 : Int) ^ 521 = 2 ^ 520 + 2 ^ 520 := by norm_num
      rw [twice]
      calc
        _ ≤ |extend (evaluate 0 known) digit * (32 : Int) ^ (count + 1)| +
            |16 * ((index % 2 : Nat) : Int) * (32 : Int) ^ count| := by
          simpa only [sub_eq_add_neg] using triangle
        _ < _ := add_lt_add centre adjustment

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

theorem raw_prediction_output_bounded (multiplier scalar : Nat) (canonical : scalar < order) :
    ∃ output, P256ScalarComplete.run (P256KnownLogProposal.rawPoint multiplier) scalar = some output ∧
      P256TableRaw.IntegerBound output := by
  obtain ⟨output, returned, bounded, _, _⟩ := P256ScalarComplete.accepted_result
    (P256KnownLogProposal.rawPoint multiplier) scalar
    ⟨P256KnownLogProposal.raw_input_is_bounded_for_every_seed multiplier,
      canonical.trans (by decide : order < limbModulus)⟩
  exact ⟨output, returned, bounded⟩

theorem raw_cross_product_widths (left right : P256PointAlgebra.Point Nat)
    (leftBound : P256TableRaw.IntegerBound left) (rightBound : P256TableRaw.IntegerBound right) :
    left.x * right.z ^ 2 < 2 ^ 768 ∧ left.y * right.z ^ 3 < 2 ^ 1024 := by
  have positive : 0 < limbModulus := by decide
  have xBound : left.x * right.z ^ 2 < limbModulus * limbModulus ^ 2 :=
    (Nat.mul_le_mul_left left.x (Nat.pow_le_pow_left rightBound.2.2.le 2)).trans_lt
      (Nat.mul_lt_mul_of_pos_right leftBound.1 (Nat.pow_pos positive))
  have yBound : left.y * right.z ^ 3 < limbModulus * limbModulus ^ 3 :=
    (Nat.mul_le_mul_left left.y (Nat.pow_le_pow_left rightBound.2.2.le 3)).trans_lt
      (Nat.mul_lt_mul_of_pos_right leftBound.2.1 (Nat.pow_pos positive))
  constructor
  · have size : limbModulus * limbModulus ^ 2 = 2 ^ 768 := by norm_num [P256CarryFault.limbModulus]
    simpa only [size] using xBound
  · have size : limbModulus * limbModulus ^ 3 = 2 ^ 1024 := by norm_num [P256CarryFault.limbModulus]
    simpa only [size] using yBound

end Cryptopals.P256ProducerStorage
