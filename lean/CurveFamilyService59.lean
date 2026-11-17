import CurveChallenge59

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurveFamilyService59
open CurveCounterFamily59 CurveFamilyAdmission59 CurveFamilyPlan59 CurveFamilyReadout59

abbrev Encoded := Option (Nat × Nat)
def encode (query : Query) (point : Group query.1) : Encoded :=
  CurveObservation59.fullKey field (-95051) (coefficient query.1) point.toAdd

theorem encode_injective (query : Query) : Function.Injective (encode query) := by
  intro left right same
  exact (CurveObservation59.full_key_injective field (-95051) (coefficient query.1)) same

variable {Ω Key Tag : Type} [Fintype Ω] [DecidableEq Ω] [DecidableEq Key] [DecidableEq Tag]

def tags (derive : Ω → Query → Encoded → Key) (mac : Ω → Query → Key → Tag)
    (sample : Ω) (query : Query) (point : Group query.1) : Tag :=
  mac sample query (derive sample query (encode query point))

noncomputable def observed (derive : Ω → Query → Encoded → Key) (mac : Ω → Query → Key → Tag)
    (secret : Nat) (sample : Ω) (query : Query) : Tag :=
  tags derive mac sample query (bases referenceCounts query ^ secret)

/-- This full-point observation is the result of the manual scalar program,
not an x-only approximation or a caller-supplied residue oracle. -/
theorem manual_observation (derive : Ω → Query → Encoded → Key) (mac : Ω → Query → Key → Tag)
    (secret : Nat) (sample : Ω) (query : Query) :
    (CanonicalScalarArithmetic.natural field (-95051 : ZMod field)
      (encode query (bases referenceCounts query)) secret).map
        (fun value => mac sample query (derive sample query value)) =
          .ok (observed derive mac secret sample query) :=
  CurveObservation59.observed_derived_tag field (-95051) (coefficient query.1)
    (derive sample query) (mac sample query) (bases referenceCounts query).toAdd secret

theorem wrong_encoding_distinct (secret : Nat) (query : Query) (member : query ∈ plan referenceCounts)
    (guess : Nat) (within : guess < query.2) (wrong : guess ≠ secret % query.2) :
    encode query (bases referenceCounts query ^ guess) ≠ encode query (bases referenceCounts query ^ secret) := by
  intro same
  have equal := encode_injective query same
  have reduced : bases referenceCounts query ^ (secret % query.2) = bases referenceCounts query ^ secret := by
    rw [← bases_exact query member, pow_mod_orderOf]
  apply wrong
  exact pow_injOn_Iio_orderOf (by simpa only [bases_exact query member] using within)
    (by simpa only [bases_exact query member] using Nat.mod_lt secret (selected_order_primes query member).pos)
    (equal.trans reduced.symm)

theorem pair_law_from_kdf_mac (derive : Ω → Query → Encoded → Key) (mac : Ω → Query → Key → Tag)
    (secret : Nat)
    (kdfLaw : ∀ query ∈ plan referenceCounts, ∀ left right : Encoded, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left = derive sample query right)).card * 2 ^ 256 ≤ Fintype.card Ω)
    (macLaw : ∀ query ∈ plan referenceCounts, ∀ left right : Encoded, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left ≠ derive sample query right ∧
        mac sample query (derive sample query left) = mac sample query (derive sample query right))).card * 2 ^ 256 ≤ Fintype.card Ω) :
    ∀ query ∈ plan referenceCounts, ∀ guess < query.2, guess ≠ secret % query.2 →
      (CurveFamilyProbability59.collision (bases referenceCounts) (tags derive mac) (observed derive mac secret) query guess).card *
        2 ^ 256 ≤ 2 * Fintype.card Ω := by
  intro query member guess within wrong
  have distinct := wrong_encoding_distinct secret query member guess within wrong
  exact SubgroupReadoutProbability57.derived_service_pair_bound (derive · query) (mac · query) _ _
    (kdfLaw query member _ _ distinct) (macLaw query member _ _ distinct)

variable {H : Type} [CommGroup H] [DecidableEq H]

theorem complete_model_count_bound (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables)
    (derive : Ω → Query → Encoded → Key) (mac : Ω → Query → Key → Tag)
    (secret : Nat) (generator publicElement : H) (within : secret < scalarBound)
    (publicValue : publicElement = generator ^ secret)
    (kdfLaw : ∀ query ∈ plan referenceCounts, ∀ left right : Encoded, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left = derive sample query right)).card * 2 ^ 256 ≤ Fintype.card Ω)
    (macLaw : ∀ query ∈ plan referenceCounts, ∀ left right : Encoded, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left ≠ derive sample query right ∧
        mac sample query (derive sample query left) = mac sample query (derive sample query right))).card * 2 ^ 256 ≤ Fintype.card Ω) :
    (CurveChallenge59.wholeFailure accelerated template rounds cap tables (tags derive mac) (observed derive mac secret)
      secret generator publicElement).card * 2 ^ 128 ≤ Fintype.card Ω :=
  CurveChallenge59.whole_count_bound accelerated template rounds cap tables (tags derive mac) (observed derive mac secret)
    secret generator publicElement within (by intro sample query _; rfl) publicValue
    (pair_law_from_kdf_mac derive mac secret kdfLaw macLaw)

end Cryptopals.CurveFamilyService59
