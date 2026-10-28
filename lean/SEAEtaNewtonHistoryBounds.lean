import SEAEtaNewtonLoop
import SEAEtaNewtonLoopCounts
import SEASeriesPowerSchedule

set_option autoImplicit false

/-! Public bounds for every retained history row, including rejected runs.
The outer-loop invariant derives row shapes and heights from original
source bounds; later extraction callers need no supplied output envelope. -/
namespace Cryptopals.SEAEtaNewtonHistoryBounds

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout SEAEtaNewtonGeneration SEAEtaNewtonLoop

def Shaped (route : Route) (config : Config) (previous : Nat→List Int) (length : Nat) : Prop :=
  ∀ k < length,(previous k).length=target route config k

theorem store_shape (route : Route) (config : Config) (previous : Nat→List Int) (i : Nat) (row : List Int)
    (before : Shaped route config previous i) (current : row.length=target route config i) :
    Shaped route config (store previous i row) (i+1) := by
  intro k inside
  by_cases same : k=i
  · subst k; simpa only [stored_row] using current
  · rw [earlier_rows previous i k row (by omega)]
    exact before k (by omega)

theorem initial_shape (route : Route) (config : Config) (domain : Domain config) :
    Shaped route config (initialHistory route config) 1 := by
  intro k inside
  have zero : k=0 := by omega
  subst k
  change (initialRow route config).length=target route config 0
  exact initial_length route config domain

theorem completed_bound (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (count i : Nat) :
    (run context route config sums count i previous).completed ≤ i+count := by
  induction count generalizing i previous with
  | zero => simp only [run,Nat.add_zero,le_refl]
  | succ count ih =>
      cases first : (SEAEtaNewtonStage.compute context route config sums previous i).failure with
      | some k => simp only [run,first]; omega
      | none =>
          have later := ih (i := i+1)
            (previous := store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values)
          simp only [run,first]
          omega

theorem run_history (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (count i : Nat) (domain : Domain config)
    (positive : 0 < i) (range : i+count ≤ config.stages+1)
    (sources : SourcesBounded context config sums)
    (bounded : HistoryBounded context config previous i) (shaped : Shaped route config previous i) :
    HistoryBounded context config (run context route config sums count i previous).history
        (run context route config sums count i previous).completed ∧
      Shaped route config (run context route config sums count i previous).history
        (run context route config sums count i previous).completed := by
  induction count generalizing i previous with
  | zero => exact ⟨bounded,shaped⟩
  | succ count ih =>
      cases first : (SEAEtaNewtonStage.compute context route config sums previous i).failure with
      | some k => simpa only [run,first] using And.intro bounded shaped
      | none =>
          have rowBound := SEAEtaNewtonStage.output_bounds context route config sums previous i domain positive
            (by omega) sources bounded
          have rowShape := (SEAEtaNewtonStage.successful_counts context route config sums previous i first).2
          have later := ih (i := i+1)
            (previous := store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values)
            (by omega) (by omega) (history_store context config previous i _ bounded rowBound)
            (store_shape route config previous i _ shaped rowShape)
          simpa only [run,first] using later

theorem complete_history (context : Context) (route : Route) (config : Config) (sums : Nat→List Int)
    (domain : Domain config) (sources : SourcesBounded context config sums) :
    HistoryBounded context config (compute context route config sums).history (compute context route config sums).completed ∧
      Shaped route config (compute context route config sums).history (compute context route config sums).completed :=
  run_history context route config sums (initialHistory route config) config.stages 1 domain (by omega) (by omega)
    sources (initial_bounds context route config) (initial_shape route config domain)

theorem complete_completed_bound (context : Context) (route : Route) (config : Config) (sums : Nat→List Int) :
    (compute context route config sums).completed ≤ config.stages+1 := by
  have bound := completed_bound context route config sums (initialHistory route config) config.stages 1
  change (run context route config sums config.stages 1 (initialHistory route config)).completed ≤ config.stages+1
  omega

theorem coefficient_height_mono (context : Context) (config : Config) (before after : Nat) (order : before ≤ after) :
    coefficientBits context config before ≤ coefficientBits context config after := by
  cases mode : context.modulus with
  | none =>
      simpa only [coefficientBits,mode] using
        SEAEtaNewtonHeights.coefficient_mono config.sourceBits config.precision config.stages before after order
  | some p => simp only [coefficientBits,mode,le_refl]

theorem complete_uniform_rows (context : Context) (route : Route) (config : Config) (sums : Nat→List Int)
    (domain : Domain config) (sources : SourcesBounded context config sums) :
    ∀ row∈matrix (compute context route config sums),Bounded row (coefficientBits context config config.stages) := by
  have history := (complete_history context route config sums domain sources).1
  have count := complete_completed_bound context route config sums
  intro row member
  obtain ⟨k,rfl⟩ := List.mem_ofFn.mp member
  exact bounded_mono _ _ _ (history k k.isLt) (coefficient_height_mono context config k config.stages (by omega))

theorem complete_series_lengths (context : Context) (config : Config) (sums : Nat→List Int)
    (domain : Domain config) (sources : SourcesBounded context config sums) :
    ∀ row∈matrix (compute context .series config sums),row.length=config.precision := by
  have history := (complete_history context .series config sums domain sources).2
  intro row member
  obtain ⟨k,rfl⟩ := List.mem_ofFn.mp member
  exact history k k.isLt

end Cryptopals.SEAEtaNewtonHistoryBounds
