import CurveEntrySharedStreamContract

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 800000

/-! A common event for the two original-entry reports. The signed input
conditions are separate from the word supply. On one fixed field, changing
the admissible curve or the supported settings leaves this event unchanged.
The paired input type carries the native width and selector restrictions. -/
namespace Cryptopals.CurvePairedAdmission59

open CurveEntryPairedContract (Input DrawPair succeeds)
open CurveEntrySharedStreamContract (succeeds_iff_raw_decisions)
open SEAEntryByteLaw (sourceTable)
open SEAEntryPrimeCompleteness (HasDraw)

variable {p rounds cap : Nat}

/-- A supplied matching budget can be zero. A missing one is the
    nonnegative square of the field width. -/
def Admissible (input : Input p) : Prop :=
  5 ≤ p ∧ SchoofCurveGuardWork.discriminant input.sea.a input.sea.b % (p : Int) ≠ 0 ∧
  ∀ q, input.matching = some q → 0 ≤ q

def Ready (bytes : DrawPair p rounds cap) : Prop :=
  p < 2 ^ 64 ∨
    (∀ i < rounds, HasDraw p cap (sourceTable bytes.1 i)) ∧
    (∀ i < rounds, HasDraw p cap (sourceTable bytes.2 i))

theorem matching_iff (p : Nat) (raw : Option Int) :
    0 ≤ SEAObservationEntryWork.matchingValue p raw ↔ ∀ q, raw = some q → 0 ≤ q := by
  cases raw with
  | none =>
      simp [SEAObservationEntryWork.matchingValue]
      positivity
  | some value => simp [SEAObservationEntryWork.matchingValue]

theorem guards_iff (input : Input p) :
    Admissible input ↔
      SchoofCurveGuardWork.accepts p input.sea.a input.sea.b = true ∧
      (SEAObservationCurveEntry.compute input.sea.csharp p input.sea.a input.sea.b).accepted = true ∧
      0 ≤ SEAObservationEntryWork.matchingValue p input.matching := by
  rw [SEAObservationCurveEntry.accepted_iff, matching_iff]
  constructor
  · rintro ⟨large, disc, budget⟩
    exact ⟨by simp [SchoofCurveGuardWork.accepts, Nat.not_lt.mpr large, disc],
      ⟨large, disc⟩, budget⟩
  · exact fun h => ⟨h.2.1.1, h.2.1.2, h.2.2⟩

/-- A witness for every allowed characteristic without assuming that
    any particular caller selected a valid curve. -/
def witness (p : Nat) : Input p where
  schoofCsharp := false
  elementary := true
  oddOnly := false
  sea := ⟨false, 1, 0, false, 0, .series, true⟩
  matching := none
  schoofSupported := by simp
  seaSupported := by simp [CurveCounterEntryDomains.Supported]

theorem witness_valid (large : 5 ≤ p) : Admissible (witness p) := by
  have small : (4 : Int) % (p : Int) = 4 := Int.emod_eq_of_lt (by decide) (by omega)
  simp [Admissible, witness, large, SchoofCurveGuardWork.discriminant, small]

variable [Fact (Nat.Prime p)]

theorem necessary (input : Input p) (bytes : DrawPair p rounds cap)
    (ok : succeeds input rounds cap bytes) : Admissible input := by
  have room : input.sea.csharp = true → 4 * SchoofCompactPrimeBound.cutoff p ≤ 2147483647 := by
    intro host
    exact (Nat.mul_le_mul_left 4 (SchoofCompactPrimeBound.cutoff_strictly_smaller p).le).trans
      (CurveCounterEntryDomains.selector_room input.sea.csharp p input.matching input.seaSupported host)
  have accepted := (SEAEntryAdmissionProbability.returned_order_iff p input.sea input.matching
    rounds cap (sourceTable bytes.2) room).mp ok.2.1
  obtain ⟨guard, _, budget⟩ := (SEAObservationEntryWork.accepted_iff _ _ _ _ _ _ _ _).mp accepted
  obtain ⟨large, disc⟩ := (SEAObservationCurveEntry.accepted_iff _ _ _ _).mp guard
  exact ⟨large, disc, (matching_iff p input.matching).mp budget⟩

theorem success_iff (input : Input p) (bytes : DrawPair p rounds cap) (positive : 0 < rounds) :
    succeeds input rounds cap bytes ↔ Admissible input ∧ Ready bytes := by
  by_cases valid : Admissible input
  · obtain ⟨left, right, budget⟩ := (guards_iff input).mp valid
    rw [succeeds_iff_raw_decisions input rounds cap bytes positive left right budget,
      SEAEntryPrimeCompleteness.prime_value_iff _ _ _ _ _ Fact.out positive,
      SEAEntryPrimeCompleteness.prime_value_iff _ _ _ _ _ Fact.out positive,
      and_iff_right valid]
    exact or_and_left.symm
  · exact iff_of_false (fun ok => valid (necessary input bytes ok)) (fun pair => valid pair.1)

theorem simultaneous_iff (large : 5 ≤ p) (positive : 0 < rounds) (bytes : DrawPair p rounds cap) :
    (∀ input : Input p, Admissible input → succeeds input rounds cap bytes) ↔ Ready bytes := by
  constructor
  · intro all
    exact ((success_iff (witness p) bytes positive).mp (all _ (witness_valid large))).2
  · exact fun ready input valid => (success_iff input bytes positive).mpr ⟨valid, ready⟩

theorem small_iff (input : Input p) (bytes : DrawPair p rounds cap) (positive : 0 < rounds)
    (small : p < 2 ^ 64) : succeeds input rounds cap bytes ↔ Admissible input :=
  (success_iff input bytes positive).trans (and_iff_left (show Ready bytes from Or.inl small))

end Cryptopals.CurvePairedAdmission59
