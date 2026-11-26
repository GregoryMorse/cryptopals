import PolynomialFactorPipeline63
import SquareFreeDegreeBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Global deterministic DDF controller budget across every square-free layer.
The multiplicity-weighted degree of the actual Yun output pays for both
the cached DDF rounds and its emitted degree buckets. -/
namespace Cryptopals.PolynomialDdfDegreeBudget63

open GF128WordPolynomial GF128WordDivision
open SquareFreeSource63 PolynomialFactorPipeline63

abbrev Layer := SquareFreeSource63.Entry

def stateFor (entry : Layer) (good : SquareFreeSource63.Good entry) : DdfCachedState63.State :=
  DdfCachedState63.initial entry.1
    (trimWords_nonempty_of_denote_nonzero _ good.1.ne_zero)
    good.1 good.2.2.1 good.2.1

theorem rounds_le_layer_degree (entry : Layer) (good : SquareFreeSource63.Good entry) :
    (DdfCachedLoop63.loop (stateFor entry good)).rounds ≤ entry.1.length - 1 := by
  have bound := DdfCachedLoop63.loop_rounds_bound (stateFor entry good)
  simpa only [DdfCachedLoop63.measure, stateFor, DdfCachedState63.initial,
    GF128WordFrobenius.ddfInitial] using bound

theorem loop_entries_le_rounds (state : DdfCachedState63.State) :
    (DdfCachedLoop63.loop state).entries.length ≤
      (DdfCachedLoop63.loop state).rounds := by
  rw [DdfCachedLoop63.loop]
  split
  · rename_i active
    have later := loop_entries_le_rounds (DdfCachedState63.step state)
    split_ifs <;> simp_all only [List.length_cons] <;> omega
  · exact Nat.zero_le _
  termination_by DdfCachedLoop63.measure state
  decreasing_by
    all_goals
      apply DdfCachedLoop63.measure_decreases
      assumption

theorem factor_degrees_length_le (state : DdfCachedState63.State) :
    (DdfCachedLoop63.factorDegrees state).length ≤
      (DdfCachedLoop63.loop state).rounds + 1 := by
  rw [DdfCachedLoop63.factorDegrees_eq, List.length_append]
  have scanned := loop_entries_le_rounds state
  have terminal : (DdfCachedLoop63.terminalEntry state).length ≤ 1 := by
    simp only [DdfCachedLoop63.terminalEntry]
    split_ifs <;> simp
  omega

/-- The sum of degrees of the emitted DDF buckets is exactly the degree of
    the square-free layer fed to this controller. -/
def degreeWeight : List DdfCachedLoop63.Entry → Nat
  | [] => 0
  | entry :: rest => entry.1.length - 1 + degreeWeight rest

def degreeSquareWeight : List DdfCachedLoop63.Entry → Nat
  | [] => 0
  | entry :: rest => (entry.1.length - 1) ^ 2 + degreeSquareWeight rest

theorem degree_square_weight_le_square (entries : List DdfCachedLoop63.Entry) :
    degreeSquareWeight entries ≤ degreeWeight entries ^ 2 := by
  induction entries with
  | nil => simp [degreeSquareWeight, degreeWeight]
  | cons entry rest ih =>
      simp only [degreeSquareWeight, degreeWeight]
      nlinarith [Nat.zero_le ((entry.1.length - 1) * degreeWeight rest)]

theorem classified_length (entry : DdfCachedLoop63.Entry)
    (good : DdfCachedLoop63.Classified entry) :
    entry.1.length = (denote entry.1).natDegree + 1 := by
  have nonempty := trimWords_nonempty_of_denote_nonzero _ good.1.ne_zero
  have length := canonical_length_eq_degree_add_one entry.1 nonempty
  simpa only [good.2.2.1, denote_trimWords] using length

theorem product_monic (entries : List DdfCachedLoop63.Entry)
    (good : ∀ entry ∈ entries, DdfCachedLoop63.Classified entry) :
    (DdfCachedLoop63.product entries).Monic := by
  induction entries with
  | nil => exact Polynomial.monic_one
  | cons entry rest ih =>
      have first := good entry List.mem_cons_self
      have later : ∀ e ∈ rest, DdfCachedLoop63.Classified e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      exact first.1.mul (ih later)

theorem degree_weight_eq_product_degree (entries : List DdfCachedLoop63.Entry)
    (good : ∀ entry ∈ entries, DdfCachedLoop63.Classified entry) :
    degreeWeight entries = (DdfCachedLoop63.product entries).natDegree := by
  induction entries with
  | nil => simp only [degreeWeight, DdfCachedLoop63.product, Polynomial.natDegree_one]
  | cons entry rest ih =>
      have first := good entry List.mem_cons_self
      have later : ∀ e ∈ rest, DdfCachedLoop63.Classified e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      rw [degreeWeight, classified_length entry first, Nat.add_sub_cancel,
        ih later, DdfCachedLoop63.product,
        Polynomial.natDegree_mul first.1.ne_zero (product_monic rest later).ne_zero]

theorem factor_degrees_weight (state : DdfCachedState63.State) :
    degreeWeight (DdfCachedLoop63.factorDegrees state) =
      (denote state.algebra.current).natDegree := by
  rw [degree_weight_eq_product_degree _ (DdfCachedLoop63.total_classified state),
    DdfCachedLoop63.total_reconstruction]

theorem layer_bucket_degree (entry : Layer) (good : SquareFreeSource63.Good entry) :
    degreeWeight (DdfCachedLoop63.factorDegrees (stateFor entry good)) =
      entry.1.length - 1 := by
  rw [factor_degrees_weight]
  have length := SquareFreeDegreeBudget63.entry_length entry good
  dsimp only [stateFor, DdfCachedState63.initial, GF128WordFrobenius.ddfInitial]
  omega

def roundSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      (DdfCachedLoop63.loop (stateFor entry (good entry List.mem_cons_self))).rounds +
        roundSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem round_sum_le_weight (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    roundSum entries good ≤ SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      have later := ih (fun e member => good e (List.mem_cons_of_mem _ member))
      have one := rounds_le_layer_degree entry first
      have weighted : entry.1.length - 1 ≤ entry.2 * (entry.1.length - 1) := by
        simpa only [one_mul] using Nat.mul_le_mul_right (entry.1.length - 1)
          (show 1 ≤ entry.2 from first.2.2.2.2)
      simp only [roundSum, SquareFreeDegreeBudget63.weight]
      omega

def bucketSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      (DdfCachedLoop63.factorDegrees (stateFor entry (good entry List.mem_cons_self))).length +
        bucketSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

def bucketDegreeSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      degreeWeight (DdfCachedLoop63.factorDegrees
        (stateFor entry (good entry List.mem_cons_self))) +
        bucketDegreeSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

def bucketDegreeSquareSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      degreeSquareWeight (DdfCachedLoop63.factorDegrees
        (stateFor entry (good entry List.mem_cons_self))) +
        bucketDegreeSquareSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem bucket_degree_square_sum_le (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    bucketDegreeSquareSum entries good ≤ (bucketDegreeSum entries good) ^ 2 := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let laterGood : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have firstBound := degree_square_weight_le_square
        (DdfCachedLoop63.factorDegrees (stateFor entry first))
      have laterBound := ih laterGood
      simp only [bucketDegreeSquareSum, bucketDegreeSum]
      nlinarith [Nat.zero_le
        (degreeWeight (DdfCachedLoop63.factorDegrees (stateFor entry first)) *
          bucketDegreeSum rest laterGood)]

theorem bucket_degree_sum_le_weight (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    bucketDegreeSum entries good ≤ SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      have later := ih (fun e member => good e (List.mem_cons_of_mem _ member))
      have one := layer_bucket_degree entry first
      have weighted : entry.1.length - 1 ≤ entry.2 * (entry.1.length - 1) := by
        simpa only [one_mul] using Nat.mul_le_mul_right (entry.1.length - 1)
          (show 1 ≤ entry.2 from first.2.2.2.2)
      simp only [bucketDegreeSum, SquareFreeDegreeBudget63.weight]
      omega

theorem bucket_sum_le_twice_weight (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    bucketSum entries good ≤ 2 * SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      have later := ih (fun e member => good e (List.mem_cons_of_mem _ member))
      have rounds := rounds_le_layer_degree entry first
      have buckets := factor_degrees_length_le (stateFor entry first)
      have positive : 0 < entry.1.length - 1 := by
        rw [SquareFreeDegreeBudget63.entry_length entry first]
        simpa only [Nat.add_sub_cancel] using first.2.2.2.1
      have weighted : entry.1.length - 1 ≤ entry.2 * (entry.1.length - 1) := by
        simpa only [one_mul] using Nat.mul_le_mul_right (entry.1.length - 1)
          (show 1 ≤ entry.2 from first.2.2.2.2)
      simp only [bucketSum, SquareFreeDegreeBudget63.weight]
      omega

def totalRounds (input : SquareFreeSource63.Input) : Nat :=
  roundSum (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)

def totalBuckets (input : SquareFreeSource63.Input) : Nat :=
  bucketSum (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)

def totalBucketDegree (input : SquareFreeSource63.Input) : Nat :=
  bucketDegreeSum (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)

def totalBucketDegreeSquares (input : SquareFreeSource63.Input) : Nat :=
  bucketDegreeSquareSum (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)

theorem total_rounds_le_degree (input : SquareFreeSource63.Input) :
    totalRounds input ≤ (denote input.value).natDegree := by
  simpa only [totalRounds, SquareFreeDegreeBudget63.run_weight input] using
    round_sum_le_weight (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)

theorem total_buckets_le_twice_degree (input : SquareFreeSource63.Input) :
    totalBuckets input ≤ 2 * (denote input.value).natDegree := by
  simpa only [totalBuckets, SquareFreeDegreeBudget63.run_weight input] using
    bucket_sum_le_twice_weight (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)

theorem total_bucket_degree_le_degree (input : SquareFreeSource63.Input) :
    totalBucketDegree input ≤ (denote input.value).natDegree := by
  simpa only [totalBucketDegree, SquareFreeDegreeBudget63.run_weight input] using
    bucket_degree_sum_le_weight (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)

theorem total_bucket_degree_squares_le_square (input : SquareFreeSource63.Input) :
    totalBucketDegreeSquares input ≤ (denote input.value).natDegree ^ 2 := by
  have squared := bucket_degree_square_sum_le (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
  have degree := total_bucket_degree_le_degree input
  unfold totalBucketDegreeSquares totalBucketDegree at *
  nlinarith [Nat.mul_self_le_mul_self degree]

end Cryptopals.PolynomialDdfDegreeBudget63
