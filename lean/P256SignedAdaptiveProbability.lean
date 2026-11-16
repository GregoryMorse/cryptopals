import P256SignedFailureEvents
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false

/-! Probability laws for actual adaptive scan prefixes. The sample space
can contain a complete random tape, and both source and initial state can
depend on it. No IID or deterministic-walk hazard is asserted here.
Availability and useful discrimination are separate measurable masses. -/
namespace Cryptopals.P256SignedAdaptiveProbability

open MeasureTheory P256SignedCandidateScan P256SignedScanPrefix P256SignedFailureEvents

variable {Ω S : Type*}

def survivalSet (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual rival : Int) (count : Nat) : Set Ω :=
  {ω | ω ∈ active ∧ survives (next ω) (state ω) candidates actual rival count}

def rejectionSet (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual : Int) (count : Nat) : Set Ω :=
  {ω | ω ∈ active ∧ rejectsAt (next ω) (state ω) candidates actual count}

def availableSet (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual rival : Int) (count : Nat) : Set Ω :=
  {ω | ω ∈ survivalSet active next state candidates actual rival count ∧
    (next ω (scan (next ω) count (state ω) candidates).state).1.available = true}

def distinctionSet (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual rival : Int) (count : Nat) : Set Ω :=
  {ω | ω ∈ active ∧ distinguishesAt (next ω) (state ω) candidates actual rival count}

theorem survival_set_nested (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual rival : Int) (count : Nat) :
    survivalSet active next state candidates actual rival (count + 1) ⊆
      survivalSet active next state candidates actual rival count :=
  fun _ h => ⟨h.1, survival_nested _ _ _ _ _ _ h.2⟩

theorem distinction_set_subset (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual rival : Int) (count : Nat) :
    distinctionSet active next state candidates actual rival count ⊆
      availableSet active next state candidates actual rival count := by
  intro ω h
  exact ⟨⟨h.1, h.2.1⟩, distinction_requires_available_attempt _ _ _ _ _ _ h.2⟩

theorem distinction_set_disjoint (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual rival : Int)
    (different : rival ≠ actual) (count : Nat) :
    Disjoint (survivalSet active next state candidates actual rival (count + 1))
      (distinctionSet active next state candidates actual rival count) := by
  apply Set.disjoint_left.mpr
  intro ω later hit
  exact distinction_excludes_next_survival _ _ _ _ _ different _ hit.2 later.2

variable [MeasurableSpace Ω]
variable (P : Measure Ω) [IsProbabilityMeasure P]

omit [IsProbabilityMeasure P] in
theorem finite_union_bound (count : Nat) (events : Fin count → Set Ω) (bound : ℝ)
    (each : ∀ index, P.real (events index) ≤ bound) :
    P.real (⋃ index, events index) ≤ (count : ℝ) * bound := by
  calc
    _ ≤ ∑ index, P.real (events index) := measureReal_iUnion_fintype_le events
    _ ≤ ∑ _index : Fin count, bound := Finset.sum_le_sum (fun index _ => each index)
    _ = _ := by simp

theorem survival_step_from_masses (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual rival : Int)
    (different : rival ≠ actual) (count : Nat) (availability discrimination : ℝ)
    (nonnegative : 0 ≤ discrimination)
    (measurableHit : MeasurableSet (distinctionSet active next state candidates actual rival count))
    (availableMass : availability * P.real (survivalSet active next state candidates actual rival count) ≤
      P.real (availableSet active next state candidates actual rival count))
    (distinctMass : discrimination * P.real (availableSet active next state candidates actual rival count) ≤
      P.real (distinctionSet active next state candidates actual rival count)) :
    P.real (survivalSet active next state candidates actual rival (count + 1)) ≤
      (1 - availability * discrimination) *
        P.real (survivalSet active next state candidates actual rival count) := by
  have nested := survival_set_nested active next state candidates actual rival count
  have hitSubset : distinctionSet active next state candidates actual rival count ⊆
      survivalSet active next state candidates actual rival count :=
    fun _ h => ⟨h.1, h.2.1⟩
  have unionMass := measureReal_union (μ := P)
    (distinction_set_disjoint active next state candidates actual rival different count) measurableHit
  have sumBound := measureReal_mono (μ := P) (Set.union_subset nested hitSubset)
  rw [unionMass] at sumBound
  have weighted := (mul_le_mul_of_nonneg_left availableMass nonnegative).trans distinctMass
  nlinarith

theorem survival_tail (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual rival : Int) (budget : Nat)
    (ratio : ℝ) (nonnegative : 0 ≤ ratio)
    (stepBound : ∀ index < budget,
      P.real (survivalSet active next state candidates actual rival (index + 1)) ≤
        ratio * P.real (survivalSet active next state candidates actual rival index)) :
    P.real (survivalSet active next state candidates actual rival budget) ≤ ratio ^ budget := by
  have all : ∀ count ≤ budget,
      P.real (survivalSet active next state candidates actual rival count) ≤ ratio ^ count := by
    intro count
    induction count with
    | zero =>
        intro _
        have atMost := measureReal_mono (μ := P)
          (Set.subset_univ (survivalSet active next state candidates actual rival 0))
        simpa only [pow_zero, measureReal_def, measure_univ, ENNReal.toReal_one] using atMost
    | succ count ih =>
        intro within
        calc
          _ ≤ ratio * P.real (survivalSet active next state candidates actual rival count) :=
            stepBound count (by omega)
          _ ≤ ratio * ratio ^ count := mul_le_mul_of_nonneg_left (ih (by omega)) nonnegative
          _ = ratio ^ (count + 1) := by rw [pow_succ]; ring
  exact all budget le_rfl

theorem true_loss_probability (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual : Int) (included : actual ∈ candidates)
    (budget : Nat) (error : ℝ)
    (perCall : ∀ index < budget, P.real (rejectionSet active next state candidates actual index) ≤ error) :
    P.real {ω | ω ∈ active ∧ ¬ retained (next ω) (state ω) candidates actual budget} ≤
      (budget : ℝ) * error := by
  have covered : {ω | ω ∈ active ∧ ¬ retained (next ω) (state ω) candidates actual budget} ⊆
      ⋃ index : Fin budget, rejectionSet active next state candidates actual index := by
    intro ω h
    obtain ⟨index, within, rejects⟩ := (lost_iff_rejected (next ω) (state ω) candidates actual included budget).1 h.2
    exact Set.mem_iUnion.mpr ⟨⟨index, within⟩, h.1, rejects⟩
  exact (measureReal_mono covered).trans (finite_union_bound P budget _ error (fun index => perCall index index.isLt))

theorem bad_scan_probability (active : Set Ω) (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual : Int) (included : actual ∈ candidates)
    (budget : Nat) (error tail : ℝ) (tailNonnegative : 0 ≤ tail)
    (perCall : ∀ index < budget, P.real (rejectionSet active next state candidates actual index) ≤ error)
    (perRival : ∀ rival ∈ candidates, rival ≠ actual →
      P.real (survivalSet active next state candidates actual rival budget) ≤ tail) :
    P.real {ω | ω ∈ active ∧ BadScan (next ω) budget (state ω) candidates actual} ≤
      (budget : ℝ) * error + (candidates.length : ℝ) * tail := by
  classical
  let events : Fin candidates.length → Set Ω := fun index =>
    {ω | ω ∈ survivalSet active next state candidates actual candidates[index.val] budget ∧ candidates[index.val] ≠ actual}
  have each : ∀ index, P.real (events index) ≤ tail := by
    intro index
    by_cases same : candidates[index.val] = actual
    · have empty : events index = ∅ := by ext ω; simp [events, same]
      simpa only [empty, measureReal_empty] using tailNonnegative
    · have subset : events index ⊆ survivalSet active next state candidates actual candidates[index.val] budget :=
        fun _ h => h.1
      exact (measureReal_mono (μ := P) subset).trans
        (perRival candidates[index.val] (List.getElem_mem index.isLt) same)
  have covered : {ω | ω ∈ active ∧ BadScan (next ω) budget (state ω) candidates actual} ⊆
      {ω | ω ∈ active ∧ ¬ retained (next ω) (state ω) candidates actual budget} ∪ ⋃ index, events index := by
    rintro ω ⟨entered, lost | ⟨rival, member, different, both⟩⟩
    · exact Or.inl ⟨entered, lost⟩
    · obtain ⟨index, within, equal⟩ := List.mem_iff_getElem.mp member
      apply Or.inr
      apply Set.mem_iUnion.mpr
      refine ⟨⟨index, within⟩, ?_⟩
      change (ω ∈ active ∧ survives (next ω) (state ω) candidates actual candidates[index] budget) ∧ candidates[index] ≠ actual
      rw [equal]
      exact ⟨⟨entered, both⟩, different⟩
  calc
    _ ≤ P.real ({ω | ω ∈ active ∧ ¬ retained (next ω) (state ω) candidates actual budget} ∪ ⋃ index, events index) :=
      measureReal_mono covered
    _ ≤ P.real {ω | ω ∈ active ∧ ¬ retained (next ω) (state ω) candidates actual budget} + P.real (⋃ index, events index) :=
      measureReal_union_le _ _
    _ ≤ _ := add_le_add (true_loss_probability P active next state candidates actual included budget error perCall)
      (finite_union_bound P candidates.length events tail each)

theorem bad_data_probability (order budget : Nat) (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator : Int) (word : List Int) (stageBound : ℝ)
    (each : ∀ index < word.length,
      P.real {ω | firstBadAt order budget (source ω) (state ω) known accumulator word index} ≤ stageBound) :
    P.real {ω | ¬ P256SignedRecoveryWord.GoodAlong order budget (source ω) (state ω) known accumulator word} ≤
      (word.length : ℝ) * stageBound := by
  have covered : {ω | ¬ P256SignedRecoveryWord.GoodAlong order budget (source ω) (state ω) known accumulator word} ⊆
      ⋃ index : Fin word.length, {ω | firstBadAt order budget (source ω) (state ω) known accumulator word index} := by
    intro ω bad
    obtain ⟨index, within, first⟩ := bad_data_has_first_bad_stage order budget (source ω) (state ω) known accumulator word bad
    exact Set.mem_iUnion.mpr ⟨⟨index, within⟩, first⟩
  exact (measureReal_mono covered).trans
    (finite_union_bound P word.length _ stageBound (fun index => each index index.isLt))

end Cryptopals.P256SignedAdaptiveProbability
