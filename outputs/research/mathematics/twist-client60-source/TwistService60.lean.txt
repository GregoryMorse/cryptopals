import TwistManualClient60
import TwistReadoutProbability60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistService60
open TwistParameters60 TwistPlan60

variable {Ω Key Tag : Type} [Fintype Ω] [DecidableEq Ω] [DecidableEq Key] [DecidableEq Tag]

def queries : List Nat := orders referenceCount ++ [modulus referenceCount,1]

noncomputable def wholeFailure (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) : Finset Ω :=
  Finset.univ.filter fun sample =>
    TwistManualClient60.experiment split hash accelerated template rounds cap tables
      derive mac secret sample jump tameFuel wildFuel ≠ some secret

omit [DecidableEq Key] in
theorem whole_failure_covered (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (within : secret < baseOrder) (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) :
    wholeFailure split hash accelerated template rounds cap tables derive mac secret jump tameFuel wildFuel ⊆
      TwistReadoutProbability60.scanFailure (TwistObserved60.tags derive mac)
        (TwistObserved60.response derive mac secret) secret ∪
      TwistParityTags60.collision (fun sample input => derive sample 1 input) (fun sample key => mac sample 1 key) := by
  intro sample bad
  by_contra safe
  have scanSafe : sample ∉ TwistReadoutProbability60.scanFailure (TwistObserved60.tags derive mac)
      (TwistObserved60.response derive mac secret) secret := by
    intro hit
    exact safe (Finset.mem_union_left _ hit)
  have parityDistinct : TwistParityTags60.tags (fun value input => derive value 1 input)
      (fun value key => mac value 1 key) sample 0 ≠
        TwistParityTags60.tags (fun value input => derive value 1 input) (fun value key => mac value 1 key) sample 1 := by
    intro same
    apply safe
    apply Finset.mem_union_right
    exact Finset.mem_filter.mpr ⟨Finset.mem_univ _, same⟩
  have recovered := TwistClient60.readout_recovers derive mac sample secret within jump tameFuel wildFuel
    (TwistReadoutProbability60.no_false_match _ _ secret sample scanSafe) parityDistinct
  have actual := TwistManualClient60.experiment_reference split hash accelerated template rounds cap tables
    derive mac secret sample jump tameFuel wildFuel
  exact (Finset.mem_filter.mp bad).2 (actual.trans recovered)

theorem small_pair_law (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (within : secret < baseOrder)
    (kdfLaw : ∀ query ∈ queries, ∀ left < field, ∀ right < field, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left = derive sample query right)).card * 2^256 ≤ Fintype.card Ω)
    (macLaw : ∀ query ∈ queries, ∀ left < field, ∀ right < field, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left ≠ derive sample query right ∧
        mac sample query (derive sample query left) = mac sample query (derive sample query right))).card * 2^256 ≤ Fintype.card Ω) :
    ∀ order ∈ orders referenceCount, ∀ guess < TwistReadoutScan60.halfBudget order,
      guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
      (TwistReadoutProbability60.collision (TwistObserved60.tags derive mac)
        (TwistObserved60.response derive mac secret) order guess).card * 2^256 ≤ 2 * Fintype.card Ω := by
  intro order member guess bounded wrong
  have present : order ∈ queries := List.mem_append_left _ member
  have distinct := TwistObserved60.wrong_raw_distinct order secret guess member within bounded wrong
  exact SubgroupReadoutProbability57.derived_service_pair_bound (derive · order) (mac · order)
    (TwistObserved60.raw order guess) (TwistObserved60.raw order secret)
    (kdfLaw order present _ (TwistObserved60.raw_canonical order guess)
      _ (TwistObserved60.raw_canonical order secret) distinct)
    (macLaw order present _ (TwistObserved60.raw_canonical order guess)
      _ (TwistObserved60.raw_canonical order secret) distinct)

/-- All wrong answers and all missing answers of both manual table variants
are covered. No success probability for the fast walk, point search or
combined-tag narrowing is assumed. Every bounded walk schedule is allowed. -/
theorem whole_count_bound (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (within : secret < baseOrder) (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat)
    (kdfLaw : ∀ query ∈ queries, ∀ left < field, ∀ right < field, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left = derive sample query right)).card * 2^256 ≤ Fintype.card Ω)
    (macLaw : ∀ query ∈ queries, ∀ left < field, ∀ right < field, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left ≠ derive sample query right ∧
        mac sample query (derive sample query left) = mac sample query (derive sample query right))).card * 2^256 ≤ Fintype.card Ω) :
    (wholeFailure split hash accelerated template rounds cap tables derive mac secret jump tameFuel wildFuel).card *
      2^128 ≤ Fintype.card Ω := by
  have scan := TwistReadoutProbability60.scan_count (TwistObserved60.tags derive mac)
    (TwistObserved60.response derive mac secret) secret (small_pair_law derive mac secret within kdfLaw macLaw)
  have parity := TwistParityTags60.collision_count (fun sample input => derive sample 1 input)
    (fun sample key => mac sample 1 key)
    (kdfLaw 1 (by simp [queries])) (macLaw 1 (by simp [queries]))
  have allocated := TwistReadoutProbability60.scan_and_parity_count (TwistObserved60.tags derive mac)
    (TwistObserved60.response derive mac secret) secret _ scan parity
  exact (Nat.mul_le_mul_right _ (Finset.card_le_card
    (whole_failure_covered split hash accelerated template rounds cap tables derive mac secret within jump tameFuel wildFuel))).trans allocated

theorem whole_probability_bound [Nonempty Ω] (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (within : secret < baseOrder) (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat)
    (kdfLaw : ∀ query ∈ queries, ∀ left < field, ∀ right < field, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left = derive sample query right)).card * 2^256 ≤ Fintype.card Ω)
    (macLaw : ∀ query ∈ queries, ∀ left < field, ∀ right < field, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample query left ≠ derive sample query right ∧
        mac sample query (derive sample query left) = mac sample query (derive sample query right))).card * 2^256 ≤ Fintype.card Ω) :
    ((wholeFailure split hash accelerated template rounds cap tables derive mac secret jump tameFuel wildFuel).card : Rat) /
      (Fintype.card Ω : Rat) ≤ 1 / (2 : Rat)^128 := by
  have count := whole_count_bound split hash accelerated template rounds cap tables derive mac secret within jump tameFuel wildFuel kdfLaw macLaw
  have denominator : (0 : Rat) < Fintype.card Ω := by exact_mod_cast Fintype.card_pos
  have security : (0 : Rat) < (2 : Rat)^128 := by positivity
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast count

end Cryptopals.TwistService60
