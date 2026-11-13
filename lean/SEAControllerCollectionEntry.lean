import SEAControllerCollectionMeaning
import SchoofCounterRootPolicyWork

set_option autoImplicit false
set_option Elab.async false

/-! Original manual-root and generated-point entry for the interleaved
collection phase. Hasse supplies the actual tighter finish interval;
no trace interval or favorable point list is a caller premise. The selected
auxiliary-prefix premise remains the explicit R8 boundary. -/
namespace Cryptopals.SEAControllerCollectionEntry

open SEAObservationStepContext SchoofPrimeResidue

variable {p : Nat} [Fact (Nat.Prime p)]

def policy (config : Configuration p) : SchoofCounterRootPolicyWork.Policy := ⟨config.csharp, false, true⟩

def root (config : Configuration p) : SchoofCounterRootPolicyWork.Root :=
  SchoofCounterRootPolicyWork.root (policy config) p

def preludeCost (config : Configuration p) : Nat :=
  (root config).work + SchoofCounterRootPolicyWork.constructionCost (root config).value 2 + 4

def preludeBudget (config : Configuration p) : Nat :=
  SchoofCounterRootPolicyWork.rootBudget (policy config) (p.size+3) +
    SchoofCounterRootPolicyWork.constructionBudget (p.size+3) + 4

noncomputable def run (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p)) :
    SEAControllerCollectionSchedule.Report :=
  let result := SEAControllerCollectionSchedule.start config (root config).value limit steps
  { result with work := preludeCost config + result.work }

theorem root_exact (config : Configuration p) : (root config).value = p.sqrt :=
  SchoofCounterRootPolicyWork.root_exact (policy config) p

theorem prelude_complete_cost (config : Configuration p) : preludeCost config ≤ preludeBudget config := by
  have rooted := SchoofCounterRootPolicyWork.root_cost (policy config) p (p.size+3) (by omega) (by omega)
  have bits : (root config).value.size ≤ p.size+3 := by
    rw [root_exact]
    exact (Nat.size_le_size (Nat.sqrt_le_self p)).trans (by omega)
  have bound := SchoofCounterRootPolicyWork.construction_cost (root config).value 2 (p.size+3) (by omega) bits (Nat.le_refl _)
  change (root config).work ≤ _ at rooted
  unfold preludeCost preludeBudget
  omega

theorem actual_hasse_interval (config : Configuration p) :
    |trace config| ≤ SEAControllerFinishWork.ceiling (root config).value := by
  let : (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).IsElliptic :=
    SEAObservationCurveEntry.fresh_curve_isElliptic config.csharp p config.a config.b config.accepted
  have hasse := SchoofGeneralFrobenius.actual_trace_hasse p config.a config.b
  have bounded := SchoofTraceReduction.hasse_integer_sqrt_bound p (trace config) hasse
  have casted : ((trace config).natAbs : Int) ≤ ((2*p.sqrt+1 : Nat) : Int) := by exact_mod_cast bounded
  rw [root_exact]
  simpa only [SEAControllerFinishWork.ceiling, Int.natCast_natAbs, Nat.cast_add, Nat.cast_mul, Nat.cast_ofNat, Nat.cast_one] using casted

theorem no_error (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : SEAControllerExactCompletion.PrimeReady (SEAControllerObservationDomain.skeleton steps) 1) :
    (run config limit steps).result ≠ .error () := by
  have initialReady : SEAControllerExactCompletion.PrimeReady
      (SEAObservationCollectionProgram.initial.observations ++ SEAControllerObservationDomain.skeleton steps) 1 := by
    simpa only [SEAObservationCollectionProgram.initial, List.nil_append] using ready
  simpa only [run, SEAControllerCollectionSchedule.start] using
    SEAControllerCollectionMeaning.loop_no_error config (root config).value limit (SEAControllerPointEntry.points config limit)
      SEAObservationCollectionProgram.initial 0 steps (SEAObservationCollectionMeaning.initial_sound config) initialReady (actual_hasse_interval config)

theorem returned_cardinality (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : SEAControllerExactCompletion.PrimeReady (SEAControllerObservationDomain.skeleton steps) 1) (value : Int × Nat)
    (returned : (run config limit steps).result = .ok (some value)) :
    value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int) := by
  have initialReady : SEAControllerExactCompletion.PrimeReady
      (SEAObservationCollectionProgram.initial.observations ++ SEAControllerObservationDomain.skeleton steps) 1 := by
    simpa only [SEAObservationCollectionProgram.initial, List.nil_append] using ready
  simp only [run, SEAControllerCollectionSchedule.start] at returned
  exact SEAControllerCollectionMeaning.returned_cardinality config (root config).value limit (SEAControllerPointEntry.points config limit)
    SEAObservationCollectionProgram.initial 0 steps (SEAObservationCollectionMeaning.initial_sound config) initialReady
    (actual_hasse_interval config) value returned

theorem verified_collects (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (checked : config.verifyObservations = true) :
    (run config limit steps).result = .ok none ∧
      (run config limit steps).state = (SEAObservationCollectionProgram.collect config steps).state ∧
      (run config limit steps).matchingWork = 0 := by
  simpa only [run, SEAControllerCollectionSchedule.start, SEAObservationCollectionProgram.collect] using
    SEAControllerCollectionSchedule.verified_loop config (root config).value limit (SEAControllerPointEntry.points config limit)
      SEAObservationCollectionProgram.initial 0 steps checked

theorem declined_state (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (returned : (run config limit steps).result = .ok none) :
    (run config limit steps).state = (SEAObservationCollectionProgram.collect config steps).state := by
  simp only [run, SEAControllerCollectionSchedule.start] at returned ⊢
  exact SEAControllerCollectionMeaning.none_collection_state config (root config).value limit (SEAControllerPointEntry.points config limit)
    SEAObservationCollectionProgram.initial 0 steps returned

end Cryptopals.SEAControllerCollectionEntry
