import P256BoundedPattern
import IntegerJacobianScalarMeter

set_option autoImplicit false

/-! Value-preserving meters for the finite prediction work. Calls to the
actual raw scalar and independent manual reference are counted even when
the reply is uninformative. Unavailable seed proposals cost one attempt.
Prices below name complete, explicitly bounded arithmetic kernels. -/
namespace Cryptopals.P256ProducerMeter

open P256CurveParameters P256CarryFault P256KnownLogProposal P256BoundedPattern P256ManualXObservation

variable (mode : Mode)

structure AnyResult where
  answer : Bool
  comparisons : Nat

def any (test : Nat → Bool) : List Nat → AnyResult
  | [] => ⟨false, 0⟩
  | value :: rest => if test value then ⟨true, 1⟩ else
      let later := any test rest
      ⟨later.answer, later.comparisons + 1⟩

theorem any_answer (test : Nat → Bool) (values : List Nat) :
    (any test values).answer = values.any test := by
  induction values with
  | nil => rfl
  | cons value rest ih => cases hit : test value <;> simp [any, hit, ih]

theorem any_comparisons (test : Nat → Bool) (values : List Nat) :
    (any test values).comparisons ≤ values.length := by
  induction values with
  | nil => exact le_rfl
  | cons value rest ih =>
      cases hit : test value
      · simpa only [any, hit, Bool.false_eq_true, ↓reduceIte, List.length_cons] using Nat.succ_le_succ ih
      · simp only [any, hit, ↓reduceIte, List.length_cons]; omega

structure PatternResult where
  bits : List Bool
  comparisons : Nat

def build (mode : Mode) (input : P256PointAlgebra.Point Nat) (multiplier : Nat) (known : List Int) :
    List Nat → PatternResult
  | [] => ⟨[], 0⟩
  | index :: rest =>
      let current := any (P256ManualXObservation.predict mode input multiplier)
        (targetRepresentatives known ((index : Int) - 16))
      let later := build mode input multiplier known rest
      ⟨current.answer :: later.bits, current.comparisons + later.comparisons⟩

theorem build_bits (input : P256PointAlgebra.Point Nat) (multiplier : Nat)
    (known : List Int) (indices : List Nat) :
    (build mode input multiplier known indices).bits =
      indices.map (fun index : Nat => labelBit mode input multiplier known ((index : Int) - 16)) := by
  induction indices with
  | nil => rfl
  | cons index rest ih => simp only [build, any_answer, ih, List.map_cons, labelBit]

theorem build_comparisons (input : P256PointAlgebra.Point Nat) (multiplier : Nat)
    (known : List Int) (indices : List Nat) :
    (build mode input multiplier known indices).comparisons ≤ indices.length * 104 := by
  induction indices with
  | nil => exact le_rfl
  | cons index rest ih =>
      have current := (any_comparisons (P256ManualXObservation.predict mode input multiplier)
        (targetRepresentatives known ((index : Int) - 16))).trans (target_representatives_bound known _)
      simp only [build, List.length_cons]
      nlinarith

structure PacketResult where
  packet : Packet
  comparisons : Nat
  proposals : Nat
  labels : Nat
  alignments : Nat
  queries : Nat

def packet (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int) : PacketResult :=
  let seed := (seeds counter).val
  if validSeed seed then
    let input := rawPoint seed
    let pattern := build mode input seed known (List.range 33)
    ⟨⟨pattern.bits, reply counter seed input, true⟩, pattern.comparisons, 1, 33, 3432, 1⟩
  else ⟨⟨[], false, false⟩, 0, 0, 0, 0, 0⟩

theorem packet_value (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int) :
    (packet mode seeds reply counter known).packet = P256BoundedPattern.packet mode seeds reply counter known := by
  cases accepted : validSeed (seeds counter).val <;>
    simp only [packet, P256BoundedPattern.packet, accepted, Bool.false_eq_true, ↓reduceIte,
      build_bits, buildPattern]

theorem packet_counts (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int) :
    let result := packet mode seeds reply counter known
    result.comparisons ≤ 3432 ∧ result.proposals ≤ 1 ∧ result.labels ≤ 33 ∧
      result.alignments ≤ 3432 ∧ result.queries ≤ 1 := by
  cases accepted : validSeed (seeds counter).val <;>
    simp only [packet, accepted, Bool.false_eq_true, ↓reduceIte]
  · exact ⟨by decide, by decide, by decide, by decide, by decide⟩
  · have bound := build_comparisons mode (rawPoint (seeds counter).val)
      (seeds counter).val known (List.range 33)
    simp only [List.length_range] at bound
    exact ⟨bound, le_rfl, le_rfl, le_rfl, le_rfl⟩

structure Prices where
  seedReadAndRange : Nat
  manualScalar : Nat
  pointEncoding : Nat
  rawScalar : Nat
  rawTableCopies : Nat
  rawApiBoundary : Nat
  referenceReduction : Nat
  projectiveComparison : Nat
  representativePreparation : Nat
  labelStorage : Nat
  candidateFiltering : Nat
  externalReply : Nat

def work (prices : Prices) (result : PacketResult) : Nat :=
  prices.seedReadAndRange + prices.candidateFiltering + result.proposals * (prices.manualScalar + prices.pointEncoding) +
    result.comparisons * (prices.rawScalar + prices.rawTableCopies + prices.rawApiBoundary + prices.referenceReduction +
      prices.manualScalar + prices.pointEncoding + prices.projectiveComparison) +
    result.alignments * prices.representativePreparation + result.labels * prices.labelStorage +
    result.queries * prices.externalReply

def attemptPrice (prices : Prices) : Nat :=
  prices.seedReadAndRange + prices.candidateFiltering + prices.manualScalar + prices.pointEncoding +
    3432 * (prices.rawScalar + prices.rawTableCopies + prices.rawApiBoundary + prices.referenceReduction +
      prices.manualScalar + prices.pointEncoding + prices.projectiveComparison) +
    3432 * prices.representativePreparation + 33 * prices.labelStorage + prices.externalReply

theorem one_attempt_work (prices : Prices) (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int) :
    work prices (packet mode seeds reply counter known) ≤ attemptPrice prices := by
  obtain ⟨comparisons, proposals, labels, alignments, queries⟩ := packet_counts mode seeds reply counter known
  unfold work attemptPrice
  nlinarith [Nat.mul_le_mul_right
      (prices.rawScalar + prices.rawTableCopies + prices.rawApiBoundary + prices.referenceReduction +
        prices.manualScalar + prices.pointEncoding + prices.projectiveComparison) comparisons,
    Nat.mul_le_mul_right (prices.manualScalar + prices.pointEncoding) proposals,
    Nat.mul_le_mul_right prices.representativePreparation alignments,
    Nat.mul_le_mul_right prices.labelStorage labels,
    Nat.mul_le_mul_right prices.externalReply queries]

end Cryptopals.P256ProducerMeter
