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

/-- A pair retained by the explicit-span scan has a signature outside the
span that preceded the scan. -/
theorem pairedGreedy_signature_outside (sums : Finset Nat)
    (pairs : List (Nat × Nat)) (signature : Nat)
    (chosen : signature ∈ (pairedGreedy sums pairs).map Prod.snd) :
    signature ∉ sums := by
  induction pairs generalizing sums with
  | nil => simp [pairedGreedy] at chosen
  | cons pair rest ih =>
      by_cases member : pair.2 ∈ sums
      · have tail : signature ∈
            (pairedGreedy sums rest).map Prod.snd := by
          simpa only [pairedGreedy, member, ite_true] using chosen
        exact ih sums tail
      · simp only [pairedGreedy, member, ite_false, List.map_cons,
          List.mem_cons] at chosen
        rcases chosen with same | tail
        · exact same ▸ member
        · intro initial
          exact ih (packedStep sums pair.2) tail
            (Finset.mem_union_left _ initial)

/-- The host's paired fallback never repeats a selected public signature.
The initial subset-XOR span contains zero and preserves it at each step. -/
theorem pairedGreedy_signatures_nodup (sums : Finset Nat)
    (pairs : List (Nat × Nat)) (zero : 0 ∈ sums) :
    ((pairedGreedy sums pairs).map Prod.snd).Nodup := by
  induction pairs generalizing sums with
  | nil => simp [pairedGreedy]
  | cons pair rest ih =>
      by_cases member : pair.2 ∈ sums
      · simpa only [pairedGreedy, member, ite_true] using ih sums zero
      · have nextZero : 0 ∈ packedStep sums pair.2 :=
          Finset.mem_union_left _ zero
        have headInNext : pair.2 ∈ packedStep sums pair.2 := by
          apply Finset.mem_union_right
          exact Finset.mem_image.mpr ⟨0, zero, by simp⟩
        have absent : pair.2 ∉
            (pairedGreedy (packedStep sums pair.2) rest).map Prod.snd := by
          intro chosen
          exact (pairedGreedy_signature_outside _ rest pair.2 chosen)
            headInNext
        simpa only [pairedGreedy, member, ite_false, List.map_cons,
          List.nodup_cons] using
          (show pair.2 ∉
              (pairedGreedy (packedStep sums pair.2) rest).map Prod.snd ∧
              ((pairedGreedy (packedStep sums pair.2) rest).map Prod.snd).Nodup
            from ⟨absent, ih (packedStep sums pair.2) nextZero⟩)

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

/-- The actual paired selector retains an independent set of packed public
signatures. This transports the explicit XOR-span decision to GF(2) rather
than assuming that distinct signatures alone imply independence. -/
theorem pairedGreedy_signatures_independent (width : Nat)
    (pairs : List (Nat × Nat))
    (bounded : ∀ pair ∈ pairs, pair.2 < 2 ^ width) :
    LinearIndepOn (ZMod 2) id
      (((pairedGreedy {0} pairs).map Prod.snd).toFinset.image
        (unpackBits width) : Set (Fin width → ZMod 2)) := by
  have signaturesBounded : ∀ value ∈ pairs.map Prod.snd,
      value < 2 ^ width := by
    intro value member
    obtain ⟨pair, inPairs, rfl⟩ := List.mem_map.mp member
    exact bounded pair inPairs
  have imageEq := packedGreedy_image_eq_explicitGreedy width
    (pairs.map Prod.snd) ∅ {0} signaturesBounded
    (by simp) (by simp)
  have pairedEq := pairedGreedy_signature_set ∅ {0} pairs
  simp only [Finset.empty_union] at pairedEq
  rw [pairedEq] at imageEq
  simp only [Finset.image_empty, Finset.image_singleton] at imageEq
  have unpackZero : unpackBits width 0 = 0 := by
    funext bit
    simp [unpackBits]
  rw [unpackZero] at imageEq
  have initial : ∀ value : Fin width → ZMod 2,
      value ∈ ({0} : Finset (Fin width → ZMod 2)) ↔
        value ∈ Submodule.span (ZMod 2)
          ((∅ : Finset (Fin width → ZMod 2)) : Set _) := by
    intro value
    simp
  have independent :=
    Cryptopals.GCM64ExplicitSpan.explicitGreedy_independent
      ((pairs.map Prod.snd).map (unpackBits width)) ∅ {0}
      initial (by simp)
  rw [← imageEq] at independent
  exact independent

theorem pairedGreedy_prefix_independent (width takeCount : Nat)
    (pairs : List (Nat × Nat))
    (bounded : ∀ pair ∈ pairs, pair.2 < 2 ^ width) :
    LinearIndepOn (ZMod 2) id
      (((((pairedGreedy {0} pairs).take takeCount).map Prod.snd).toFinset).image
        (unpackBits width) : Set (Fin width → ZMod 2)) := by
  have full := pairedGreedy_signatures_independent width pairs bounded
  apply full.mono
  intro value member
  obtain ⟨signature, inPrefix, rfl⟩ := Finset.mem_image.mp member
  apply Finset.mem_image.mpr
  refine ⟨signature, ?_, rfl⟩
  have inPrefixList : signature ∈
      ((pairedGreedy {0} pairs).take takeCount).map Prod.snd := by
    simpa using inPrefix
  rw [List.map_take] at inPrefixList
  exact List.mem_toFinset.mpr (List.mem_of_mem_take inPrefixList)

theorem pairedGreedy_at_least_seventeen (pairs : List (Nat × Nat))
    (enough : 17 ≤ (packedGreedy ∅ {0} (pairs.map Prod.snd)).card) :
    17 ≤ (pairedGreedy {0} pairs).length := by
  rw [pairedGreedy_signature_set ∅ {0} pairs] at enough
  simpa only [Finset.empty_union, List.length_map] using
    enough.trans (List.toFinset_card_le _)

end Cryptopals.GCM64PairedSelector
