import TwistPointExact60
import TwistCoordinateScan60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistObserved60
open TwistParameters60 TwistPlan60 TwistCoordinateFiber60
open QuadraticTwistProjective ConcreteCurve

def coordinate (order : Nat) : Nat :=
  ((TwistPointSource60.select referenceCount order [order]).1.map Prod.fst).getD 0

def raw (order scalar : Nat) : Nat :=
  ProjectiveIntegerLadder.ladder field 534 (coordinate order) scalar width

theorem raw_canonical (order scalar : Nat) : raw order scalar < field := by
  unfold raw ProjectiveIntegerLadder.ladder ProjectiveIntegerLadder.result
  exact AffineCanonicalCoordinates.normalize_bounded field _

theorem selected_basis (order : Nat) (member : order ∈ orders referenceCount) :
    ∃ point : TwistPointExact60.Point, addOrderOf point = order ∧
      groupU (178 : F) 2 point = some (coordinate order : F) := by
  obtain ⟨result, found, _⟩ := TwistPointSource60.prime_sources order member
  obtain ⟨point, exactOrder, encoding⟩ := TwistPointExact60.prime_source_exact order member result.1 result.2 found
  exact ⟨point, exactOrder, by simpa only [coordinate, found, Option.map_some, Option.getD_some] using encoding⟩

theorem selected_nonzero (order : Nat) (member : order ∈ orders referenceCount)
    (point : TwistPointExact60.Point) (exactOrder : addOrderOf point = order)
    (encoding : groupU (178 : F) 2 point = some (coordinate order : F)) : (coordinate order : F) ≠ 0 := by
  intro zero
  have period : order • point = 0 := by rw [← exactOrder]; exact addOrderOf_nsmul_eq_zero point
  have killed := (decoded_zero_iff (178 : F) 2 order point (by decide +kernel)
    (selected_admissions order member).2.2.1 period).mp
      (by simp only [decoded, encoding, Option.getD_some, zero])
  have one : order = 1 := by rw [← exactOrder, killed, addOrderOf_zero]
  exact (selected_primes order member).ne_one one

theorem raw_geometry (order : Nat) (member : order ∈ orders referenceCount)
    (point : TwistPointExact60.Point) (exactOrder : addOrderOf point = order)
    (encoding : groupU (178 : F) 2 point = some (coordinate order : F))
    (scalar : Nat) (bounded : scalar < 2^width) :
    raw order scalar = (decoded (178 : F) 2 (scalar • point)).val := by
  have law := TwistPointExact60.integer_ladder point (coordinate order) scalar encoding
    (selected_nonzero order member point exactOrder encoding) bounded
  have values := congrArg ZMod.val law
  change raw order scalar % field = _ at values
  rwa [Nat.mod_eq_of_lt (raw_canonical order scalar)] at values

/-- The service and candidate generator both run the actual manual reduced
ladder. The scalar in `response` is private; the collector receives its tag. -/
def tags {Ω Key Tag : Type} (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (order scalar : Nat) : Tag :=
  mac sample order (derive sample order (raw order scalar))

def response {Ω Key Tag : Type} (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (sample : Ω) (order : Nat) : Tag := tags derive mac sample order secret

theorem wrong_raw_distinct (order secret guess : Nat) (member : order ∈ orders referenceCount)
    (secretBound : secret < baseOrder) (within : guess < TwistReadoutScan60.halfBudget order)
    (wrong : guess ≠ TwistUnsignedOracle.unsignedResidue order secret) : raw order guess ≠ raw order secret := by
  obtain ⟨point, exactOrder, encoding⟩ := selected_basis order member
  have positive := (selected_primes order member).pos
  have guessBound : guess < 2^width := by
    have orderBound := (selected_admissions order member).2.2.2.1
    unfold TwistReadoutScan60.halfBudget at within
    omega
  rw [raw_geometry order member point exactOrder encoding guess guessBound,
    raw_geometry order member point exactOrder encoding secret (secretBound.trans scalar_room)]
  intro same
  exact TwistCoordinateScan60.wrong_half_coordinate (178 : F) 2 point order secret guess
    (by decide +kernel) positive (selected_admissions order member).2.2.1 exactOrder within wrong
    ((ZMod.val_injective _ ) same)

theorem scan_recovers {Ω Key Tag : Type} [DecidableEq Tag]
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (sample : Ω) (order : Nat) (member : order ∈ orders referenceCount)
    (secretBound : secret < baseOrder)
    (separated : ∀ guess < TwistReadoutScan60.halfBudget order,
      guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
      tags derive mac sample order guess ≠ response derive mac secret sample order) :
    (TwistReadoutScan60.scanFrom (tags derive mac sample order)
      (response derive mac secret sample order) (TwistReadoutScan60.halfBudget order) 0).1 =
        some (TwistUnsignedOracle.unsignedResidue order secret) := by
  obtain ⟨point, exactOrder, encoding⟩ := selected_basis order member
  have positive := (selected_primes order member).pos
  have half := TwistUnsignedOracle.unsigned_within_half order secret positive
  have targetBound : TwistUnsignedOracle.unsignedResidue order secret < 2^width := by
    have orderBound := (selected_admissions order member).2.2.2.1
    omega
  apply TwistReadoutScan60.scan_hit _ _ _ _ _ (Nat.zero_le _)
    (by simpa only [Nat.zero_add, TwistReadoutScan60.halfBudget] using half)
  · unfold response tags
    rw [raw_geometry order member point exactOrder encoding _ targetBound,
      raw_geometry order member point exactOrder encoding secret (secretBound.trans scalar_room)]
    exact TwistUnsignedOracle.unsigned_tag_matches point order secret
      (fun value => mac sample order (derive sample order (decoded (178 : F) 2 value).val))
      positive exactOrder (fun value => by rw [decoded_neg])
  · intro guess _ before
    exact separated guess (before.trans half) (by omega)

theorem collection_recovers {Ω Key Tag : Type} [DecidableEq Tag]
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (sample : Ω) (secretBound : secret < baseOrder)
    (separated : ∀ order ∈ orders referenceCount, ∀ guess < TwistReadoutScan60.halfBudget order,
      guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
      tags derive mac sample order guess ≠ response derive mac secret sample order) :
    (TwistReadoutScan60.collect (tags derive mac sample) (response derive mac secret sample)
      (orders referenceCount)).1 = some (TwistReadoutScan60.unsignedRecords secret (orders referenceCount)) :=
  TwistReadoutScan60.collection_from_scans _ _ _ _
    (fun order member => scan_recovers derive mac secret sample order member secretBound (separated order member))

end Cryptopals.TwistObserved60
