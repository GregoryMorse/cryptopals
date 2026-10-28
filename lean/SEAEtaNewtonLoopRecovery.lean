import SEAEtaNewtonLoop
import SEAEtaNewtonSemantics

set_option autoImplicit false

/-! Whole-loop recovery from mathematical norm recurrences. The theorem
never assumes runtime division acceptance. Integer acceptance is derived
cell by cell; composite recovery uses the actual unit denominators.
Finite support states the real allocated prefixes and zero extension. -/
namespace Cryptopals.SEAEtaNewtonLoopRecovery

open SEASeriesReductionWork SEASeriesStreams SEAEtaNewtonLayout SEAEtaNewtonGeneration
open SEAEtaNewtonStageBounds SEAEtaNewtonLoop SEAEtaNewtonSemantics

variable {R : Type*} [CommRing R]

def Correct (f : Int→+*R) (targetValues : Nat→Nat→R) (previous : Nat→List Int) (length : Nat) : Prop :=
  ∀ k < length,stream f (previous k)=targetValues k

def Supported (route : Route) (config : Config) (targetValues : Nat→Nat→R) : Prop :=
  ∀ k ≤ config.stages,∀ n,target route config k ≤ n → targetValues k n=0

theorem row_stream (f : Int→+*R) (values : List Int) (targetValues : Nat→R) (length : Nat)
    (shape : values.length=length) (inside : ∀ n < length,f (values.getD n 0)=targetValues n)
    (outside : ∀ n,length ≤ n → targetValues n=0) : stream f values=targetValues := by
  funext n
  by_cases reached : n < length
  · exact inside n reached
  · have absent : values.length ≤ n := by omega
    change f (values.getD n 0)=targetValues n
    rw [List.getD_eq_default values 0 absent,map_zero,outside n (by omega)]

theorem correct_store (f : Int→+*R) (targetValues : Nat→Nat→R) (previous : Nat→List Int) (i : Nat) (row : List Int)
    (earlier : Correct f targetValues previous i) (current : stream f row=targetValues i) :
    Correct f targetValues (store previous i row) (i+1) := by
  intro k inside
  by_cases equal : k=i
  · subst k; simpa only [stored_row] using current
  · rw [earlier_rows previous i k row (by omega)]
    exact earlier k (by omega)

theorem initial_correct (f : Int→+*R) (route : Route) (config : Config) (targetValues : Nat→Nat→R)
    (base : targetValues 0=SEAEtaPowerStreams.oneStream) :
    Correct f targetValues (initialHistory route config) 1 := by
  intro k inside
  have zero : k=0 := by omega
  subst k
  change stream f (1::List.replicate (target route config 0-1) 0)=targetValues 0
  exact (unit_stream f (target route config 0)).trans base.symm

theorem integer_run (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int)
    (targetValues : Nat→Nat→Int) (count i : Nat) (mode : context.modulus=none)
    (positive : 0 < i) (range : i+count ≤ config.stages+1)
    (earlier : Correct (RingHom.id Int) targetValues previous i)
    (supports : Supported route config targetValues)
    (recurrences : ∀ j,0 < j → j ≤ config.stages →
      Recurrence route config (fun k => stream (RingHom.id Int) (sums k)) targetValues j) :
    (run context route config sums count i previous).failure=none ∧
      Correct (RingHom.id Int) targetValues (run context route config sums count i previous).history
        (run context route config sums count i previous).completed := by
  induction count generalizing i previous with
  | zero => exact ⟨rfl,earlier⟩
  | succ count ih =>
      have stage : i ≤ config.stages := by omega
      obtain ⟨accepted,values⟩ := integer_stage context route config sums previous targetValues i mode positive earlier
        (recurrences i positive stage)
      have current : stream (RingHom.id Int) (SEAEtaNewtonStage.compute context route config sums previous i).values=targetValues i := by
        rw [values]
        apply row_stream (RingHom.id Int) _ _ (target route config i) (flat_length _ _)
        · intro n inside
          simpa only [RingHom.id_apply] using flat_coefficient (targetValues i) _ n inside
        · exact supports i stage
      have stored := correct_store (RingHom.id Int) targetValues previous i
        (SEAEtaNewtonStage.compute context route config sums previous i).values earlier current
      have later := ih (i := i+1) (previous := store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values)
        (by omega) (by omega) stored
      simpa only [run,accepted] using later

theorem composite_run (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int)
    (p : Nat) (targetValues : Nat→Nat→ZMod p) (count i : Nat) (mode : context.modulus=some p)
    (positive : 0 < i) (range : i+count ≤ config.stages+1)
    (earlier : Correct (Int.castRingHom (ZMod p)) targetValues previous i)
    (supports : Supported route config targetValues)
    (units : ∀ j,0 < j → j ≤ config.stages → j.Coprime p)
    (recurrences : ∀ j,0 < j → j ≤ config.stages →
      Recurrence route config (fun k => stream (Int.castRingHom (ZMod p)) (sums k)) targetValues j) :
    (run context route config sums count i previous).failure=none ∧
      Correct (Int.castRingHom (ZMod p)) targetValues (run context route config sums count i previous).history
        (run context route config sums count i previous).completed := by
  induction count generalizing i previous with
  | zero => exact ⟨rfl,earlier⟩
  | succ count ih =>
      have stage : i ≤ config.stages := by omega
      obtain ⟨accepted,cells⟩ := composite_stage context route config sums previous i p targetValues mode
        (units i positive stage) earlier (recurrences i positive stage)
      have shape := (SEAEtaNewtonStage.successful_counts context route config sums previous i accepted).2
      have current := row_stream (Int.castRingHom (ZMod p)) _ (targetValues i) (target route config i) shape cells (supports i stage)
      have stored := correct_store (Int.castRingHom (ZMod p)) targetValues previous i
        (SEAEtaNewtonStage.compute context route config sums previous i).values earlier current
      have later := ih (i := i+1) (previous := store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values)
        (by omega) (by omega) stored
      simpa only [run,accepted] using later

theorem integer_complete (context : Context) (route : Route) (config : Config) (sums : Nat→List Int)
    (targetValues : Nat→Nat→Int) (mode : context.modulus=none)
    (base : targetValues 0=SEAEtaPowerStreams.oneStream) (supports : Supported route config targetValues)
    (recurrences : ∀ j,0 < j → j ≤ config.stages →
      Recurrence route config (fun k => stream (RingHom.id Int) (sums k)) targetValues j) :
    (compute context route config sums).failure=none ∧
      Correct (RingHom.id Int) targetValues (compute context route config sums).history (compute context route config sums).completed := by
  exact integer_run context route config sums (initialHistory route config) targetValues config.stages 1 mode
    (by omega) (by omega) (initial_correct (RingHom.id Int) route config targetValues base) supports recurrences

theorem composite_complete (context : Context) (route : Route) (config : Config) (sums : Nat→List Int)
    (p : Nat) (targetValues : Nat→Nat→ZMod p) (mode : context.modulus=some p)
    (base : targetValues 0=SEAEtaPowerStreams.oneStream) (supports : Supported route config targetValues)
    (units : ∀ j,0 < j → j ≤ config.stages → j.Coprime p)
    (recurrences : ∀ j,0 < j → j ≤ config.stages →
      Recurrence route config (fun k => stream (Int.castRingHom (ZMod p)) (sums k)) targetValues j) :
    (compute context route config sums).failure=none ∧
      Correct (Int.castRingHom (ZMod p)) targetValues (compute context route config sums).history (compute context route config sums).completed := by
  exact composite_run context route config sums (initialHistory route config) p targetValues config.stages 1 mode
    (by omega) (by omega) (initial_correct (Int.castRingHom (ZMod p)) route config targetValues base) supports units recurrences

end Cryptopals.SEAEtaNewtonLoopRecovery
