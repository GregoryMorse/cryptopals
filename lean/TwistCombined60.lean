import TwistComputedEntry60
import TwistCorrelation60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistCombined60
open TwistParameters60 TwistPlan60 TwistComputedEntry60
open TwistCoordinateFiber60 QuadraticTwistProjective ConcreteCurve

def raw (prepared : Prepared) (scalar : Nat) : Nat :=
  ProjectiveIntegerLadder.ladder field 534 prepared.combined scalar width

theorem raw_canonical (prepared : Prepared) (scalar : Nat) : raw prepared scalar < field := by
  unfold raw ProjectiveIntegerLadder.ladder ProjectiveIntegerLadder.result
  exact AffineCanonicalCoordinates.normalize_bounded field _

theorem selected_basis : ∃ point : TwistPointExact60.Point,
    addOrderOf point = modulus referenceCount ∧
    groupU (178 : F) 2 point = some (normal.combined : F) := by
  obtain ⟨result, found, _⟩ := TwistPointSource60.combined_source
  obtain ⟨point, exactOrder, encoding⟩ := TwistPointExact60.combined_source_exact result.1 result.2 found
  refine ⟨point, exactOrder, ?_⟩
  simpa only [normal, sourceCoordinate, found, Option.map_some, Option.getD_some] using encoding

theorem selected_nonzero (point : TwistPointExact60.Point)
    (exactOrder : addOrderOf point = modulus referenceCount)
    (encoding : groupU (178 : F) 2 point = some (normal.combined : F)) :
    (normal.combined : F) ≠ 0 := by
  intro zero
  have period : modulus referenceCount • point = 0 := by
    rw [← exactOrder]
    exact addOrderOf_nsmul_eq_zero point
  have killed := (decoded_zero_iff (178 : F) 2 (modulus referenceCount) point
    (by decide +kernel) combined_admission.2.2.1 period).mp
      (by simp only [decoded, encoding, Option.getD_some, zero])
  have one : modulus referenceCount = 1 := by rw [← exactOrder, killed, addOrderOf_zero]
  rw [reference_modulus] at one
  norm_num at one

theorem raw_geometry (point : TwistPointExact60.Point)
    (exactOrder : addOrderOf point = modulus referenceCount)
    (encoding : groupU (178 : F) 2 point = some (normal.combined : F))
    (scalar : Nat) (bounded : scalar < 2^width) :
    raw normal scalar = (decoded (178 : F) 2 (scalar • point)).val := by
  have law := TwistPointExact60.integer_ladder point normal.combined scalar encoding
    (selected_nonzero point exactOrder encoding) bounded
  have values := congrArg ZMod.val law
  change raw normal scalar % field = _ at values
  rwa [Nat.mod_eq_of_lt (raw_canonical normal scalar)] at values

theorem raw_mod (secret : Nat) (within : secret < baseOrder) :
    raw normal (secret % modulus referenceCount) = raw normal secret := by
  obtain ⟨point, exactOrder, encoding⟩ := selected_basis
  have bounded := within.trans scalar_room
  rw [raw_geometry point exactOrder encoding _ ((Nat.mod_le _ _).trans_lt bounded),
    raw_geometry point exactOrder encoding secret bounded]
  have reduction : (secret % modulus referenceCount) • point = secret • point := by
    simpa only [exactOrder] using mod_addOrderOf_nsmul point secret
  rw [reduction]

variable {Ω Key Tag : Type} [DecidableEq Tag]

def tags (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (scalar : Nat) : Tag :=
  mac sample (modulus count) (derive sample (modulus count) (raw prepared scalar))

def filter (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (observed : Tag) (values : List Nat) : List Nat :=
  TwistCorrelation60.distinct (values.filter fun value =>
    decide (tags derive mac sample count prepared value = observed))

theorem filter_mem (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (observed : Tag) (values : List Nat) (value : Nat) :
    value ∈ filter derive mac sample count prepared observed values ↔
      value ∈ values ∧ tags derive mac sample count prepared value = observed := by
  simp only [filter, TwistCorrelation60.distinct_mem, List.mem_filter, decide_eq_true_eq]

theorem filter_length (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (observed : Tag) (values : List Nat) :
    (filter derive mac sample count prepared observed values).length ≤ values.length :=
  (TwistCorrelation60.distinct_length _).trans (List.length_filter_le _ _)

theorem true_retained (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (secret : Nat) (within : secret < baseOrder) (values : List Nat)
    (represented : secret % modulus referenceCount ∈ values) :
    secret % modulus referenceCount ∈ filter derive mac sample referenceCount normal
      (tags derive mac sample referenceCount normal secret) values := by
  apply (filter_mem derive mac sample referenceCount normal _ values _).mpr
  refine ⟨represented, ?_⟩
  unfold tags
  rw [raw_mod secret within]

/-- Narrowing uses only separation for the actual candidate list against
the actual response. The full recovery proof does not require narrowing:
false positive tags can increase work but cannot discard the true branch. -/
theorem narrowed (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (secret : Nat) (within : secret < baseOrder) (values : List Nat)
    (canonical : ∀ value ∈ values, value < modulus referenceCount)
    (separated : ∀ value ∈ values, raw normal value ≠ raw normal secret →
      tags derive mac sample referenceCount normal value ≠ tags derive mac sample referenceCount normal secret) :
    (filter derive mac sample referenceCount normal
      (tags derive mac sample referenceCount normal secret) values).length ≤ 2 := by
  obtain ⟨point, exactOrder, encoding⟩ := selected_basis
  have period : modulus referenceCount • point = 0 := by
    rw [← exactOrder]
    exact addOrderOf_nsmul_eq_zero point
  have positive : 0 < modulus referenceCount := by rw [reference_modulus]; decide +kernel
  have contained : (filter derive mac sample referenceCount normal
      (tags derive mac sample referenceCount normal secret) values).toFinset ⊆
        {secret % modulus referenceCount, modulus referenceCount - secret % modulus referenceCount} := by
    intro value member
    have hit := (filter_mem derive mac sample referenceCount normal _ values value).mp (List.mem_toFinset.mp member)
    have same : raw normal value = raw normal secret := by
      by_contra different
      exact separated value hit.1 different hit.2
    have valueBound := (canonical value hit.1).trans combined_admission.2.2.2.1
    rw [raw_geometry point exactOrder encoding value valueBound,
      raw_geometry point exactOrder encoding secret (within.trans scalar_room)] at same
    have signs := TwistUnsignedOracle.tag_match_has_signed_residue point (modulus referenceCount)
      secret value (decoded (178 : F) 2) positive exactOrder (canonical value hit.1)
      (fun left right _ _ equal =>
        (decoded_eq_iff_sign (178 : F) 2 (modulus referenceCount) _ _ (by decide +kernel)
          combined_admission.2.2.1
          (TwistCoordinateScan60.scalar_period _ _ point _ left period)
          (TwistCoordinateScan60.scalar_period _ _ point _ right period)).mp equal)
      ((ZMod.val_injective _) same)
    simpa only [Finset.mem_insert, Finset.mem_singleton] using signs
  have nodup : (filter derive mac sample referenceCount normal
      (tags derive mac sample referenceCount normal secret) values).Nodup :=
    TwistCorrelation60.distinct_nodup _
  rw [← List.toFinset_card_of_nodup nodup]
  exact (Finset.card_le_card contained).trans Finset.card_le_two

end Cryptopals.TwistCombined60
