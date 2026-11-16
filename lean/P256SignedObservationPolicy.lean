import P256SignedRecoveryGroup

set_option autoImplicit false

/-! Conservative negative-observation policy. A failed protocol response
is a counted query but carries no exclusion: an unrelated later failure
must not be mistaken for identification of the current signed digit.
Full two-sided certified patterns remain a separate supported route. -/
namespace Cryptopals.P256SignedObservationPolicy

open P256SignedCandidateScan P256SignedRecoveryGroup P256SignedSequence
open P256ObservationCertificate

def clearOnly (prediction : Int → Bool) (answer : Bool) : Observation :=
  ⟨if answer then prediction else fun _ => false, answer, true⟩

theorem clear_only_agrees_iff (prediction : Int → Bool) (answer : Bool) (digit : Int) :
    (clearOnly prediction answer).Agrees digit ↔ answer = true → prediction digit = true := by
  cases answer <;> simp [clearOnly, Observation.Agrees]

theorem false_answer_keeps_every_digit (prediction : Int → Bool) (digit : Int) :
    (clearOnly prediction false).keeps digit = true := by
  simp [keeps_iff, clear_only_agrees_iff]

theorem false_answer_preserves_candidates (prediction : Int → Bool) (candidates : List Int) :
    candidates.filter (clearOnly prediction false).keeps = candidates := by
  simp [clearOnly, Observation.keeps]

theorem false_answer_still_counts_as_query (prediction : Int → Bool) :
    (clearOnly prediction false).available = true := rfl

theorem rejected_true_digit_event (prediction : Int → Bool) (answer : Bool) (actual : Int) :
    ¬ (clearOnly prediction answer).Agrees actual ↔ answer = true ∧ prediction actual = false := by
  cases answer <;> cases value : prediction actual <;>
    simp [clear_only_agrees_iff, value]

variable {F : Type*} [Field F] [DecidableEq F]

def RegionSound (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (order : Nat) (known : List Int) (prediction : Int → Bool) : Prop :=
  ∀ scalar < order, ∀ digit rest, visible scalar = known ++ digit :: rest →
    simulated profile b base probe scalar = true → prediction digit = true

def sampledClearOnly (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (publicValue : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat)
    (prediction : Int → Bool) : Observation :=
  clearOnly prediction (response profile b base probe publicValue scalar)

theorem faithful_implies_region_sound (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (order : Nat) (known : List Int) (prediction : Int → Bool)
    (faithful : RegionFaithful profile b base probe order known prediction) :
    RegionSound profile b base probe order known prediction := by
  intro scalar canonical digit rest word successful
  rw [faithful scalar canonical digit rest word]
  exact successful

theorem sound_sample_retains_true_digit (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (publicValue : (AffinePointArithmetic.curve (-3) b).Point) (scalar order : Nat)
    (known : List Int) (prediction : Int → Bool) (digit : Int) (rest : List Int)
    (canonical : scalar < order) (given : publicValue = (scalar : Int) • base)
    (word : visible scalar = known ++ digit :: rest)
    (sound : RegionSound profile b base probe order known prediction) :
    (sampledClearOnly profile b base probe publicValue scalar prediction).Agrees digit := by
  apply (clear_only_agrees_iff _ _ _).2
  intro successful
  apply sound scalar canonical digit rest word
  rw [← response_eq_simulated profile b base probe publicValue scalar given]
  exact successful

theorem sampled_rejection_event (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (publicValue : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat)
    (prediction : Int → Bool) (actual : Int) :
    ¬ (sampledClearOnly profile b base probe publicValue scalar prediction).Agrees actual ↔
      response profile b base probe publicValue scalar = true ∧ prediction actual = false :=
  rejected_true_digit_event _ _ _

end Cryptopals.P256SignedObservationPolicy
