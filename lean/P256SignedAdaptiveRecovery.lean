import P256SignedAdaptiveProbability

set_option autoImplicit false

/-! The scan laws are composed only on histories whose preceding stages
were good and did not finish by public readout. The true digit's inclusion
is proved from the actual source word, not supplied as a sampling law. -/
namespace Cryptopals.P256SignedAdaptiveRecovery

open MeasureTheory P256SignedSequence P256SignedCompatibility
open P256SignedCandidateScan P256SignedRecovery P256SignedRecoveryWord
open P256SignedScanPrefix P256SignedFailureEvents P256SignedAdaptiveProbability

def IncludedAlong (order : Nat) : List Int → Int → List Int → Prop
  | _, _, [] => True
  | known, accumulator, actual :: rest =>
      actual ∈ stageCandidates order known accumulator ∧
        IncludedAlong order (known ++ [actual]) (extend accumulator actual) rest

theorem included_along_word (order secret : Nat) (canonical : secret < order)
    (known : List Int) (accumulator : Int) (word : List Int)
    (bounded : Bounded word) (whole : evaluate accumulator word = (secret : Int))
    (start : 1 ≤ accumulator ∨ accumulator = 0 ∧ ∀ digit rest, word = digit :: rest → 1 ≤ digit)
    (path : Path 0 (known ++ word) 0) : IncludedAlong order known accumulator word := by
  induction word generalizing known accumulator with
  | nil => trivial
  | cons actual rest ih =>
      have first : 1 ≤ accumulator ∨ accumulator = 0 ∧ 1 ≤ actual := by
        rcases start with positive | ⟨zero, initial⟩
        · exact Or.inl positive
        · exact Or.inr ⟨zero, initial actual rest rfl⟩
      have numeric := true_digit_admissible order secret accumulator actual rest canonical bounded whole first
      obtain ⟨boundary, before, afterDigit, crossing, _⟩ := (path_append 0 known (actual :: rest) 0).1 path
      have feasible : compatible (known ++ [actual]) = true := by
        apply (compatible_iff _).2
        exact ⟨afterDigit, (path_append 0 known [actual] afterDigit).2 ⟨boundary, before, afterDigit, crossing, rfl⟩⟩
      refine ⟨(stage_candidates_membership _ _ _ _).2 ⟨numeric, feasible⟩, ?_⟩
      apply ih (known ++ [actual]) (extend accumulator actual)
      · exact bounded_tail actual rest bounded
      · exact whole
      · exact Or.inl (next_positive accumulator actual (bounded_head actual rest bounded).1 first)
      · simpa only [List.append_assoc, List.singleton_append] using path

theorem canonical_word_included (order secret : Nat) (canonical : secret < order)
    (width : secret < 2 ^ 256) : IncludedAlong order [] 0 (visible secret) := by
  apply included_along_word order secret canonical [] 0 (visible secret)
    (visible_bounded secret) (visible_value secret width)
  · refine Or.inr ⟨rfl, ?_⟩
    intro digit rest shape
    exact (visible_first_positive secret width digit rest shape).1
  · simpa only [List.nil_append] using visible_source_path secret width

theorem singleton_implies_local_good {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator actual : Int) (rest : List Int)
    (singleton : (stageScan order budget source state known accumulator).candidates = [actual]) :
    LocalGood order budget source state known accumulator actual rest := by
  classical
  let next := fun current => source current known
  let candidates := stageCandidates order known accumulator
  have present : actual ∈ (scan next budget state candidates).candidates := by
    change actual ∈ (stageScan order budget source state known accumulator).candidates
    simp only [singleton, List.mem_singleton]
  refine ⟨((scan_membership next budget state candidates actual).1 present).2, ?_⟩
  intro _ rival member different
  by_contra absent
  have agrees : ∀ observation ∈ (scan next budget state candidates).observations, observation.Agrees rival := by
    intro observation used
    by_contra disagreement
    exact absent ⟨observation, used, disagreement⟩
  have retainedRival := (scan_membership next budget state candidates rival).2 ⟨member, agrees⟩
  change rival ∈ (stageScan order budget source state known accumulator).candidates at retainedRival
  rw [singleton] at retainedRival
  exact different (List.mem_singleton.mp retainedRival)

theorem local_bad_requires_bad_scan {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator actual : Int) (rest : List Int)
    (included : actual ∈ stageCandidates order known accumulator)
    (bad : ¬ LocalGood order budget source state known accumulator actual rest) :
    BadScan (fun current => source current known) budget state (stageCandidates order known accumulator) actual := by
  apply (bad_scan_iff_not_singleton _ _ _ _ _ included (stage_candidates_nodup order known accumulator)).2
  intro singleton
  exact bad (singleton_implies_local_good order budget source state known accumulator actual rest singleton)

variable {Ω S : Type*} [MeasurableSpace Ω]

def AlongLaw (P : Measure Ω) (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (error ratio : ℝ) :
    (Ω → S) → Set Ω → List Int → Int → List Int → Prop
  | _, _, _, _, [] => True
  | state, active, known, accumulator, actual :: rest =>
      if ready order known accumulator (actual :: rest) then True else
      let next := fun ω current => source ω current known
      let candidates := stageCandidates order known accumulator
      (∀ index < budget, P.real (rejectionSet active next state candidates actual index) ≤ error) ∧
      (∀ rival ∈ candidates, rival ≠ actual → ∀ index < budget,
        P.real (survivalSet active next state candidates actual rival (index + 1)) ≤
          ratio * P.real (survivalSet active next state candidates actual rival index)) ∧
      AlongLaw P order budget source error ratio
        (fun ω => (stageScan order budget (source ω) (state ω) known accumulator).state)
        {ω | ω ∈ active ∧ LocalGood order budget (source ω) (state ω) known accumulator actual rest}
        (known ++ [actual]) (extend accumulator actual) rest

variable (P : Measure Ω) [IsProbabilityMeasure P]

theorem local_bad_probability (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (active : Set Ω) (known : List Int) (accumulator actual : Int) (rest : List Int)
    (included : actual ∈ stageCandidates order known accumulator) (error ratio : ℝ)
    (nonnegative : 0 ≤ ratio)
    (perCall : ∀ index < budget, P.real (rejectionSet active
      (fun ω current => source ω current known) state (stageCandidates order known accumulator) actual index) ≤ error)
    (perStep : ∀ rival ∈ stageCandidates order known accumulator, rival ≠ actual → ∀ index < budget,
      P.real (survivalSet active (fun ω current => source ω current known) state
        (stageCandidates order known accumulator) actual rival (index + 1)) ≤
      ratio * P.real (survivalSet active (fun ω current => source ω current known) state
        (stageCandidates order known accumulator) actual rival index)) :
    P.real {ω | ω ∈ active ∧ ¬ LocalGood order budget (source ω) (state ω) known accumulator actual rest} ≤
      (budget : ℝ) * error + 33 * ratio ^ budget := by
  have covered : {ω | ω ∈ active ∧ ¬ LocalGood order budget (source ω) (state ω) known accumulator actual rest} ⊆
      {ω | ω ∈ active ∧ BadScan (fun current => source ω current known) budget (state ω)
        (stageCandidates order known accumulator) actual} :=
    fun ω bad => ⟨bad.1, local_bad_requires_bad_scan order budget (source ω) (state ω) known accumulator actual rest included bad.2⟩
  have scanBound := bad_scan_probability P active (fun ω current => source ω current known) state
    (stageCandidates order known accumulator) actual included budget error (ratio ^ budget)
    (pow_nonneg nonnegative budget) perCall
    (fun rival member different => survival_tail P active (fun ω current => source ω current known) state
      (stageCandidates order known accumulator) actual rival budget ratio nonnegative (perStep rival member different))
  have castSize : ((stageCandidates order known accumulator).length : ℝ) ≤ 33 := by
    exact_mod_cast stage_candidates_bound order known accumulator
  exact (measureReal_mono covered).trans (scanBound.trans
    (add_le_add le_rfl (mul_le_mul_of_nonneg_right castSize (pow_nonneg nonnegative budget))))

theorem good_data_from_adaptive_laws (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (active : Set Ω) (known : List Int) (accumulator : Int) (word : List Int)
    (included : IncludedAlong order known accumulator word) (error ratio : ℝ)
    (errorNonnegative : 0 ≤ error) (ratioNonnegative : 0 ≤ ratio)
    (law : AlongLaw P order budget source error ratio state active known accumulator word) :
    P.real {ω | ω ∈ active ∧ ¬ GoodAlong order budget (source ω) (state ω) known accumulator word} ≤
      (word.length : ℝ) * ((budget : ℝ) * error + 33 * ratio ^ budget) := by
  induction word generalizing state active known accumulator with
  | nil => simp only [GoodAlong, not_true_eq_false, and_false, Set.ofPred_false, measureReal_empty, List.length_nil, Nat.cast_zero, zero_mul]; exact le_rfl
  | cons actual rest ih =>
      cases early : ready order known accumulator (actual :: rest) with
      | true =>
          simp only [GoodAlong, early, ↓reduceIte, not_true_eq_false, and_false, Set.ofPred_false, measureReal_empty]
          positivity
      | false =>
          simp only [AlongLaw, early, Bool.false_eq_true, ↓reduceIte] at law
          have covered : {ω | ω ∈ active ∧ ¬ GoodAlong order budget (source ω) (state ω) known accumulator (actual :: rest)} ⊆
              {ω | ω ∈ active ∧ ¬ LocalGood order budget (source ω) (state ω) known accumulator actual rest} ∪
                {ω | (ω ∈ active ∧ LocalGood order budget (source ω) (state ω) known accumulator actual rest) ∧
                  ¬ GoodAlong order budget (source ω) (stageScan order budget (source ω) (state ω) known accumulator).state
                    (known ++ [actual]) (extend accumulator actual) rest} := by
            intro ω bad
            by_cases stageGood : LocalGood order budget (source ω) (state ω) known accumulator actual rest
            · exact Or.inr ⟨⟨bad.1, stageGood⟩, fun later => bad.2
                ((good_along_cons _ _ _ _ _ _ _ _).2 (Or.inr ⟨stageGood, later⟩))⟩
            · exact Or.inl ⟨bad.1, stageGood⟩
          have firstBound := local_bad_probability P order budget source state active known accumulator actual rest
            included.1 error ratio ratioNonnegative law.1 law.2.1
          have laterBound := ih _ _ _ _ included.2 law.2.2
          calc
            _ ≤ P.real ({ω | ω ∈ active ∧ ¬ LocalGood order budget (source ω) (state ω) known accumulator actual rest} ∪
                {ω | (ω ∈ active ∧ LocalGood order budget (source ω) (state ω) known accumulator actual rest) ∧
                  ¬ GoodAlong order budget (source ω) (stageScan order budget (source ω) (state ω) known accumulator).state
                    (known ++ [actual]) (extend accumulator actual) rest}) := measureReal_mono covered
            _ ≤ _ + _ := measureReal_union_le _ _
            _ ≤ _ := add_le_add firstBound laterBound
            _ = _ := by simp only [List.length_cons, Nat.cast_add, Nat.cast_one]; ring

end Cryptopals.P256SignedAdaptiveRecovery
