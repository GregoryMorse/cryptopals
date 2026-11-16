import P256ManualXObservation
import P256SignedObservationPolicy
import P256RepresentativeCoverage

set_option autoImplicit false

/-! A finite, materialized prediction table and one-proposal source. Each
label tests both boundary completions at 52 explicit alignments.
These representatives are data, not a certificate for unobserved suffixes.
The reply is one external observation; rejected seeds consume an attempt. -/
namespace Cryptopals.P256BoundedPattern

open P256CurveParameters P256CarryFault P256KnownLogProposal P256ManualXObservation
open P256SignedSequence P256SignedCandidateScan P256SignedObservationPolicy

def representative (known : List Int) (digit : Int) (index : Nat) : Option Nat :=
  let value := P256RepresentativeCoverage.minimumValue (extend (evaluate 0 known) digit) (index % 2) (index / 2)
  if 0 ≤ value ∧ value < (order : Int) then
    let scalar := value.toNat
    if (visible scalar).take (known.length + 1) == known ++ [digit] then some scalar else none
  else none

def representatives (known : List Int) (digit : Int) : List Nat :=
  (List.range 104).filterMap (representative known digit)

theorem representative_canonical (known : List Int) (digit : Int) (shift scalar : Nat)
    (returned : representative known digit shift = some scalar) : scalar < order := by
  dsimp only [representative] at returned
  split at returned
  · rename_i within
    split at returned
    · simp only [Option.some.injEq] at returned
      omega
    · cases returned
  · cases returned

theorem representative_has_prefix (known : List Int) (digit : Int) (shift scalar : Nat)
    (returned : representative known digit shift = some scalar) :
    (visible scalar).take (known.length + 1) = known ++ [digit] := by
  dsimp only [representative] at returned
  split at returned
  · split at returned
    · rename_i samePrefix
      simp only [Option.some.injEq] at returned
      simpa only [returned] using (beq_iff_eq.mp samePrefix)
    · cases returned
  · cases returned

theorem representatives_bound (known : List Int) (digit : Int) :
    (representatives known digit).length ≤ 104 := by
  simpa only [representatives, List.length_range] using
    List.length_filterMap_le (representative known digit) (List.range 104)

theorem representatives_canonical (known : List Int) (digit : Int) (scalar : Nat)
    (member : scalar ∈ representatives known digit) : scalar < order := by
  obtain ⟨shift, _, returned⟩ := List.mem_filterMap.mp member
  exact representative_canonical known digit shift scalar returned

theorem representatives_have_prefix (known : List Int) (digit : Int) (scalar : Nat)
    (member : scalar ∈ representatives known digit) :
    (visible scalar).take (known.length + 1) = known ++ [digit] := by
  obtain ⟨shift, _, returned⟩ := List.mem_filterMap.mp member
  exact representative_has_prefix known digit shift scalar returned

/- Public completion precedes sampling. Only proper, nonfinal prefixes
belong in the prediction pool; a completed scalar must not keep a rival
label alive merely because its independent multiplication is correct. -/
def targetRepresentative (known : List Int) (digit : Int) (index : Nat) : Option Nat :=
  match representative known digit index with
  | none => none
  | some scalar => if known.length + 1 < (visible scalar).length then some scalar else none

def targetRepresentatives (known : List Int) (digit : Int) : List Nat :=
  (List.range 104).filterMap (targetRepresentative known digit)

theorem target_representatives_bound (known : List Int) (digit : Int) :
    (targetRepresentatives known digit).length ≤ 104 := by
  simpa only [targetRepresentatives, List.length_range] using
    List.length_filterMap_le (targetRepresentative known digit) (List.range 104)

theorem target_representative_properties (known : List Int) (digit : Int) (index scalar : Nat)
    (returned : targetRepresentative known digit index = some scalar) :
    representative known digit index = some scalar ∧ known.length + 1 < (visible scalar).length := by
  unfold targetRepresentative at returned
  split at returned
  · cases returned
  · rename_i value original
    split at returned
    · rename_i nonfinal
      simp only [Option.some.injEq] at returned
      subst value
      exact ⟨original, nonfinal⟩
    · cases returned

theorem target_representatives_subset (known : List Int) (digit : Int) (scalar : Nat)
    (member : scalar ∈ targetRepresentatives known digit) : scalar ∈ representatives known digit := by
  obtain ⟨index, within, returned⟩ := List.mem_filterMap.mp member
  exact List.mem_filterMap.mpr ⟨index, within, (target_representative_properties known digit index scalar returned).1⟩

theorem target_representatives_nonfinal (known : List Int) (digit : Int) (scalar : Nat)
    (member : scalar ∈ targetRepresentatives known digit) : known.length + 1 < (visible scalar).length := by
  obtain ⟨index, _, returned⟩ := List.mem_filterMap.mp member
  exact (target_representative_properties known digit index scalar returned).2

variable (mode : Mode)

def labelBit (input : P256PointAlgebra.Point Nat) (multiplier : Nat)
    (known : List Int) (digit : Int) : Bool :=
  (targetRepresentatives known digit).any (P256ManualXObservation.predict mode input multiplier)

def buildPattern (input : P256PointAlgebra.Point Nat) (multiplier : Nat) (known : List Int) : List Bool :=
  (List.range 33).map (fun index : Nat => labelBit mode input multiplier known ((index : Int) - 16))

def lookup (bits : List Bool) (digit : Int) : Bool :=
  if -16 ≤ digit ∧ digit ≤ 16 then (bits[(digit + 16).toNat]?).getD false else false

theorem pattern_length (input : P256PointAlgebra.Point Nat) (multiplier : Nat) (known : List Int) :
    (buildPattern mode input multiplier known).length = 33 := by simp [buildPattern]

theorem lookup_built_pattern (input : P256PointAlgebra.Point Nat) (multiplier : Nat)
    (known : List Int) (index : Fin 33) :
    lookup (buildPattern mode input multiplier known) ((index.val : Int) - 16) =
      labelBit mode input multiplier known ((index.val : Int) - 16) := by
  have within := index.isLt
  have range : -16 ≤ (index.val : Int) - 16 ∧ (index.val : Int) - 16 ≤ 16 := by omega
  simp [lookup, range, buildPattern, within]

theorem empty_pattern_is_false (digit : Int) : lookup [] digit = false := by
  simp only [lookup, List.getElem?_nil, Option.getD_none, ite_self]

theorem label_bit_is_finite_simulation (multiplier : Nat) (known : List Int) (digit : Int) :
    labelBit mode (rawPoint multiplier) multiplier known digit = true ↔
      ∃ scalar ∈ targetRepresentatives known digit,
        P256ManualXObservation.outcome mode (rawPoint multiplier) multiplier scalar = true := by
  simp only [labelBit, List.any_eq_true, P256ManualXObservation.predict_exact]

structure Packet where
  bits : List Bool
  answer : Bool
  available : Bool

def Packet.observation (payload : Packet) : Observation :=
  if payload.available then clearOnly (lookup payload.bits) payload.answer else skipped

def packet (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int) : Packet :=
  let seed := (seeds counter).val
  if validSeed seed then
    let input := rawPoint seed
    ⟨buildPattern mode input seed known, reply counter seed input, true⟩
  else ⟨[], false, false⟩

def source (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int) : Observation × Nat :=
  ((packet mode seeds reply counter known).observation, counter + 1)

theorem packet_bits_bound (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int) :
    (packet mode seeds reply counter known).bits.length ≤ 33 := by
  dsimp only [packet]
  split
  · exact (pattern_length mode _ _ _).le
  · exact Nat.zero_le _

theorem packet_availability (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int) :
    (packet mode seeds reply counter known).available = validSeed (seeds counter).val := by
  dsimp only [packet]
  cases validSeed (seeds counter).val <;> simp only [↓reduceIte, Bool.false_eq_true]

theorem observation_availability (payload : Packet) : payload.observation.available = payload.available := by
  cases present : payload.available <;> simp only [Packet.observation, present, ↓reduceIte,
    Bool.false_eq_true, clearOnly, skipped]

theorem source_counter (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int) :
    (source mode seeds reply counter known).2 = counter + 1 := rfl

theorem invalid_seed_is_one_skipped_attempt (seeds : Nat → Fin limbModulus)
    (reply : Nat → Nat → P256PointAlgebra.Point Nat → Bool) (counter : Nat) (known : List Int)
    (invalid : validSeed (seeds counter).val = false) :
    source mode seeds reply counter known = (skipped, counter + 1) := by
  simp only [source, packet, invalid, Bool.false_eq_true, ↓reduceIte, Packet.observation]

theorem false_reply_preserves_every_label (bits : List Bool) (digit : Int) :
    (Packet.observation ⟨bits, false, true⟩).keeps digit = true :=
  false_answer_keeps_every_digit (lookup bits) digit

end Cryptopals.P256BoundedPattern
