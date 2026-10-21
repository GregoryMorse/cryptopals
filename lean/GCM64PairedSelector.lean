import GCM64PackedSignatureSpan

set_option autoImplicit false

/-! Keep the source tweak alongside the signature through the explicit
subset-XOR scan. The host returns tweaks, while the span theorem counts
signatures; this module relates the two without assuming unique tweaks. -/
namespace Cryptopals.GCM64PairedSelector

open Cryptopals.GCM64PackedSignatureSpan

def pairedGreedy (sums : Finset Nat) : List (Nat × Nat) → List (Nat × Nat)
  | [] => []
  | pair :: rest =>
      if pair.2 ∈ sums then pairedGreedy sums rest
      else pair :: pairedGreedy (packedStep sums pair.2) rest

theorem pairedGreedy_signature_set (selected sums : Finset Nat)
    (pairs : List (Nat × Nat)) :
    packedGreedy selected sums (pairs.map Prod.snd) =
      selected ∪ ((pairedGreedy sums pairs).map Prod.snd).toFinset := by
  induction pairs generalizing selected sums with
  | nil => simp [pairedGreedy, packedGreedy]
  | cons pair rest ih =>
      by_cases member : pair.2 ∈ sums
      · simp only [List.map_cons, packedGreedy, pairedGreedy,
          member, ite_true]
        exact ih selected sums
      · simp only [List.map_cons, packedGreedy, pairedGreedy,
          member, ite_false, List.map_cons, List.toFinset_cons]
        rw [ih (insert pair.2 selected) (packedStep sums pair.2)]
        simp only [Finset.insert_eq]
        ac_rfl

theorem pairedGreedy_at_least_seventeen (pairs : List (Nat × Nat))
    (enough : 17 ≤ (packedGreedy ∅ {0} (pairs.map Prod.snd)).card) :
    17 ≤ (pairedGreedy {0} pairs).length := by
  rw [pairedGreedy_signature_set ∅ {0} pairs] at enough
  simpa only [Finset.empty_union, List.length_map] using
    enough.trans (List.toFinset_card_le _)

end Cryptopals.GCM64PairedSelector
