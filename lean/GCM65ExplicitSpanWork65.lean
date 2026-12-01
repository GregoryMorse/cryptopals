import GCM64PackedSignatureSpan

set_option autoImplicit false

/-! Mathematical work certificate for the explicit-span reference fallback.
The host loops return before the seventeenth span expansion. This module
charges the XOR-image visits; signature construction and membership/hash
lookups are separate obligations in the complete Challenge 65 work join. -/
namespace Cryptopals.GCM65ExplicitSpanWork65

open Cryptopals.GCM64PackedSignatureSpan

/-- Source-shaped accepted signatures that actually trigger a span expansion.
The signature which reaches `width` returns the selected window first. -/
def expandedValues (width : Nat) : List Nat → Finset Nat → Nat → List Nat
  | [], _, _ => []
  | value :: rest, sums, selected =>
      if value ∈ sums then expandedValues width rest sums selected
      else if selected + 1 = width then []
      else value :: expandedValues width rest
        (packedStep sums value) (selected + 1)

theorem expandedValues_length_le (width : Nat) (values : List Nat)
    (sums : Finset Nat) (selected : Nat) (beforeReturn : selected < width) :
    (expandedValues width values sums selected).length ≤
      width - 1 - selected := by
  induction values generalizing sums selected with
  | nil => simp [expandedValues]
  | cons value rest ih =>
      by_cases member : value ∈ sums
      · simp only [expandedValues, member, ite_true]
        exact ih sums selected beforeReturn
      · by_cases final : selected + 1 = width
        · simp [expandedValues, member, final]
        · have next : selected + 1 < width := by omega
          simp only [expandedValues, member, ite_false, final,
            List.length_cons]
          have tail := ih (packedStep sums value) (selected + 1) next
          omega

theorem source_expanded_values_le_16 (width : Nat) (values : List Nat)
    (positive : 0 < width) (widthBound : width ≤ 17) :
    (expandedValues width values ({0} : Finset Nat) 0).length ≤ 16 := by
  have generic := expandedValues_length_le width values
    ({0} : Finset Nat) 0 positive
  omega

def spanXorBitWork (rounds : Nat)
    (expanded : Fin rounds → Fin 2 → List Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    2048 * packedVisitWork (expanded round attempt) ({0} : Finset Nat)

theorem span_xor_bit_work_le (rounds : Nat)
    (expanded : Fin rounds → Fin 2 → List Nat)
    (roundBound : rounds ≤ 127)
    (expansionBound : ∀ round attempt,
      (expanded round attempt).length ≤ 16) :
    spanXorBitWork rounds expanded ≤ 34090782720 := by
  have each (round : Fin rounds) (attempt : Fin 2) :
      2048 * packedVisitWork (expanded round attempt) ({0} : Finset Nat)
        ≤ 2048 * 65535 :=
    Nat.mul_le_mul_left 2048
      (packedVisitWork_le_65535 _ (expansionBound round attempt))
  unfold spanXorBitWork
  calc
    (∑ round : Fin rounds, ∑ attempt : Fin 2,
        2048 * packedVisitWork (expanded round attempt) ({0} : Finset Nat))
        ≤ ∑ _round : Fin rounds, ∑ _attempt : Fin 2, 2048 * 65535 := by
          apply Finset.sum_le_sum
          intro round _
          apply Finset.sum_le_sum
          intro attempt _
          exact each round attempt
    _ = rounds * (2 * (2048 * 65535)) := by simp
    _ ≤ 34090782720 := by omega

theorem source_span_xor_bit_work_le (rounds : Nat)
    (width : Fin rounds → Fin 2 → Nat)
    (signatures : Fin rounds → Fin 2 → List Nat)
    (roundBound : rounds ≤ 127)
    (widthPositive : ∀ round attempt, 0 < width round attempt)
    (widthBound : ∀ round attempt, width round attempt ≤ 17) :
    spanXorBitWork rounds
      (fun round attempt => expandedValues (width round attempt)
        (signatures round attempt) ({0} : Finset Nat) 0) ≤
      34090782720 := by
  apply span_xor_bit_work_le rounds _ roundBound
  intro round attempt
  exact source_expanded_values_le_16 _ _
    (widthPositive round attempt) (widthBound round attempt)

end Cryptopals.GCM65ExplicitSpanWork65
