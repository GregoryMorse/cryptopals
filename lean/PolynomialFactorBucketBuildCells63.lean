import PolynomialFactorOutputTotalCells63

set_option autoImplicit false
set_option Elab.async false

/-! Source-shaped linked-list construction on the cached-DDF bucket path:
loop entry cons cells, the optional terminal entry, `factorDegrees` append
copies, EDF bucket lifting, and layer append copies. -/
namespace Cryptopals.PolynomialFactorBucketBuildCells63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open DdfCachedLoop63 PolynomialEDFCheckedAggregateBudget63
open PolynomialEDFCheckedBucketLift63

theorem factor_degrees_entry_length (state : DdfCachedState63.State) :
    (factorDegrees state).length =
      (loop state).entries.length + (terminalEntry state).length := by
  rw [factorDegrees_eq, List.length_append]

theorem factor_degrees_loop_length_le (state : DdfCachedState63.State) :
    (loop state).entries.length ≤ (factorDegrees state).length := by
  rw [factor_degrees_entry_length]
  omega

theorem terminal_entry_length_le_one (state : DdfCachedState63.State) :
    (terminalEntry state).length ≤ 1 := by
  simp only [terminalEntry]
  split_ifs <;> simp

theorem lift_entries_length (entries : List DdfCachedLoop63.Entry)
    (classified : ∀ entry ∈ entries, Classified entry) :
    (liftEntries entries classified).length = entries.length := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [liftEntries, List.length_cons]
      exact congrArg Nat.succ (ih
        (fun later member => classified later (List.mem_cons_of_mem _ member)))

/-- The number of bucket nodes cannot exceed their total polynomial degree. -/
theorem bucket_length_le_degree_sum (buckets : List EDFBucket) :
    buckets.length ≤ bucketDegreeSum buckets := by
  induction buckets with
  | nil => rfl
  | cons bucket rest ih =>
      have positive := bucket.positiveDegree
      simp only [List.length_cons, bucketDegreeSum]
      omega

noncomputable def layerBucketBuildCells :
    (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      let state := PolynomialDdfDegreeBudget63.stateFor entry
        (good entry List.mem_cons_self)
      3 * (factorDegrees state).length + (loop state).entries.length +
        layerBucketBuildCells rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem layer_bucket_build_cells_le
    (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    layerBucketBuildCells entries good ≤
      4 * (liftLayers entries good).length := by
  induction entries with
  | nil => simp [layerBucketBuildCells, liftLayers]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      let state := PolynomialDdfDegreeBudget63.stateFor entry first
      have loopLe := factor_degrees_loop_length_le state
      have tail := ih later
      have lifted := lift_entries_length (factorDegrees state)
        (total_classified state)
      change 3 * (factorDegrees state).length +
          (loop state).entries.length + layerBucketBuildCells rest later ≤
        4 * ((liftEntries (factorDegrees state) (total_classified state) ++
          liftLayers rest later).length)
      rw [List.length_append, lifted]
      omega

theorem checked_bucket_build_cells_le (input : SquareFreeSource63.Input) :
    layerBucketBuildCells (PolynomialDdfCheckedLayerBudget63.Layers input)
      (PolynomialDdfCheckedLayerBudget63.traced_good input) ≤
      4 * (denote input.value).natDegree := by
  have built := layer_bucket_build_cells_le
    (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  have length := bucket_length_le_degree_sum (checkedBuckets input)
  have degree := PolynomialDdfCheckedLayerBudget63.traced_bucket_degree_le_degree input
  rw [← checked_buckets_degree_eq input] at degree
  exact built.trans (Nat.mul_le_mul_left 4 (length.trans degree))

noncomputable def factorWordsBucketBuildCells
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) : Nat :=
  layerBucketBuildCells
    (PolynomialDdfCheckedLayerBudget63.Layers
      (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty))
    (PolynomialDdfCheckedLayerBudget63.traced_good
      (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty))

theorem factor_words_bucket_build_cells_le
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    factorWordsBucketBuildCells value nonempty ≤
      4 * (denote value).natDegree := by
  have bound := checked_bucket_build_cells_le
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty] at bound
  exact bound

noncomputable def factorWordsAllListCells
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) : Nat :=
  PolynomialFactorOutputTotalCells63.factorWordsOutputListCells value nonempty +
    factorWordsBucketBuildCells value nonempty

theorem factor_words_all_list_cells_le
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    factorWordsAllListCells value nonempty ≤
      2 * (denote value).natDegree * (denote value).natDegree +
        7 * (denote value).natDegree := by
  have output := PolynomialFactorOutputTotalCells63.factor_words_output_list_cells_le
    value nonempty
  have buckets := factor_words_bucket_build_cells_le value nonempty
  unfold factorWordsAllListCells
  omega

noncomputable def coveredCachedFactorWithBucketBuild
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) : Nat :=
  PolynomialEdfTerminalCells63.coveredCachedFactorWithTerminals value nonempty +
    factorWordsBucketBuildCells value nonempty

theorem covered_cached_factor_bucket_build_decomposes
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    coveredCachedFactorWithBucketBuild value nonempty =
      PolynomialFactorCachedDdfCovered63.coveredCachedFactorCharge value nonempty +
        factorWordsAllListCells value nonempty := by
  rw [coveredCachedFactorWithBucketBuild,
    PolynomialFactorOutputTotalCells63.covered_cached_factor_decomposes]
  simp only [factorWordsAllListCells]
  omega

theorem covered_cached_factor_with_bucket_build_le
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    coveredCachedFactorWithBucketBuild value nonempty ≤
      PolynomialFactorCoveredComponents63.coveredFactorComponentsCap
        value.length (denote value).natDegree +
      PolynomialFactorCachedDdfCovered63.cachedDdfCoveredCap
        (denote value).natDegree +
      2 * (denote value).natDegree * (denote value).natDegree +
      7 * (denote value).natDegree := by
  rw [covered_cached_factor_bucket_build_decomposes]
  have base := PolynomialFactorCachedDdfCovered63.covered_cached_factor_charge_le
    value nonempty
  have lists := factor_words_all_list_cells_le value nonempty
  omega

end Cryptopals.PolynomialFactorBucketBuildCells63
