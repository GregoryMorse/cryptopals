import Fault66AdaptiveHazardBudget
import Fault66ProjectedBranchRange
import Fault66FullWidthSourceCallBudget
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The fault-input coefficient pairs executed by the source-shaped
classifier and the victim all have nonzero left coefficients below the
certified prime subgroup order, for a canonical 125-bit scalar. This connects
the adaptive collision lemma to the actual operation-trace recurrence. -/
namespace Cryptopals.Fault66SourcePairEnvelope

open Cryptopals.ConcreteCurve
open Cryptopals.FaultOracle
open Cryptopals.Fault66AdaptiveHazardBudget

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

private theorem coefficient_ge_start (start : Nat) (bits : List Bool) :
    start ≤ coefficient start bits := by
  induction bits generalizing start with
  | nil => simp [coefficient]
  | cons bit rest ih =>
    have next : start ≤ 2 * start + (if bit then 1 else 0) := by
      cases bit <;> simp <;> omega
    have later := ih (2 * start + (if bit then 1 else 0))
    simpa only [coefficient, List.foldl_cons] using next.trans later

private theorem operation_trace_left_range (start : Nat)
    (bits : List Bool) (startPositive : 0 < start)
    (finalBelow : coefficient start bits < order) :
    ∀ pair ∈ operationTrace start bits,
      0 < pair.1 ∧ pair.1 < order := by
  induction bits generalizing start with
  | nil => simp [operationTrace]
  | cons bit rest ih =>
    let next := 2 * start + (if bit then 1 else 0)
    have nextBound : next ≤ coefficient start (bit :: rest) := by
      simpa only [coefficient, List.foldl_cons, next] using
        coefficient_ge_start next rest
    have nextBelow : next < order := nextBound.trans_lt finalBelow
    have startBelow : start < order := by
      have lower : start ≤ next := by
        dsimp [next]
        cases bit <;> simp <;> omega
      omega
    have doubledBelow : 2 * start < order := by
      have lower : 2 * start ≤ next := by
        dsimp [next]
        cases bit <;> simp
      omega
    have tailBelow : coefficient next rest < order := by
      simpa only [coefficient, List.foldl_cons, next] using finalBelow
    have tail := ih next (by dsimp [next]; omega) tailBelow
    intro pair membership
    simp only [operationTrace, List.mem_append] at membership
    rcases membership with current | later
    · cases bit <;> simp [traceStep] at current <;> rcases current with rfl | rfl <;> omega
    · exact tail pair later

theorem victim_pair_left_range (bits : List Bool)
    (canonical : coefficient 1 bits < order) :
    ∀ pair ∈ operationTrace 1 bits,
      0 < pair.1 ∧ pair.1 < order :=
  operation_trace_left_range 1 bits (by decide) canonical

private theorem operation_trace_right_le_left (start : Nat)
    (bits : List Bool) (positive : 0 < start) :
    ∀ pair ∈ operationTrace start bits, pair.2 ≤ pair.1 := by
  induction bits generalizing start with
  | nil => simp [operationTrace]
  | cons bit rest ih =>
    let next := 2 * start + (if bit then 1 else 0)
    have tail := ih next (by dsimp [next]; omega)
    intro pair membership
    simp only [operationTrace, List.mem_append] at membership
    rcases membership with current | later
    · cases bit <;> simp [traceStep] at current <;>
        rcases current with rfl | rfl <;> omega
    · exact tail pair later

theorem victim_pair_right_le_left (bits : List Bool) :
    ∀ pair ∈ operationTrace 1 bits, pair.2 ≤ pair.1 :=
  operation_trace_right_le_left 1 bits (by decide)

def classifierPairs (known : List Bool) : List (Nat × Nat) :=
  operationTrace 1 known ++
    let value := coefficient 1 known
    [(value, value), (2 * value, 1),
      (2 * value, 2 * value),
      (2 * value + 1, 2 * value + 1)]

def proposedPairs (known fullBits : List Bool) : List (Nat × Nat) :=
  classifierPairs known ++ operationTrace 1 fullBits

private theorem subgroup_order_above_124 : 2 ^ 124 < order := by decide

theorem classifier_pair_left_range (known : List Bool)
    (knownLength : known.length ≤ 122) :
    ∀ pair ∈ classifierPairs known,
      0 < pair.1 ∧ pair.1 < order := by
  let value := coefficient 1 known
  have valuePositive : 0 < value := by
    have lower := coefficient_ge_start 1 known
    dsimp [value]
    omega
  have doubledBound :=
    Cryptopals.Fault66ProjectedBranchRange.branch_coefficient_below_124
      known true knownLength
  have doubledBelow : 2 * value + 1 < order := by
    dsimp [value]
    exact doubledBound.trans subgroup_order_above_124
  have valueBelow : value < order := by omega
  have prefixRange := victim_pair_left_range known
    (by simpa [value] using valueBelow)
  intro pair membership
  simp only [classifierPairs, List.mem_append] at membership
  rcases membership with earlier | current
  · exact prefixRange pair earlier
  · simp only [List.mem_cons, List.not_mem_nil, or_false] at current
    rcases current with rfl | rfl | rfl | rfl <;> dsimp [value] at * <;> omega

theorem classifier_pair_right_le_left (known : List Bool) :
    ∀ pair ∈ classifierPairs known, pair.2 ≤ pair.1 := by
  have positive : 0 < coefficient 1 known := by
    have lower := coefficient_ge_start 1 known
    omega
  intro pair membership
  simp only [classifierPairs, List.mem_append] at membership
  rcases membership with earlier | current
  · exact victim_pair_right_le_left known pair earlier
  · simp only [List.mem_cons, List.not_mem_nil, or_false] at current
    rcases current with rfl | rfl | rfl | rfl <;> omega

theorem proposed_pair_left_range (known fullBits : List Bool)
    (knownLength : known.length ≤ 122)
    (canonical : coefficient 1 fullBits < order) :
    ∀ pair ∈ proposedPairs known fullBits,
      0 < pair.1 ∧ pair.1 < order := by
  intro pair membership
  simp only [proposedPairs, List.mem_append] at membership
  rcases membership with classifier | victim
  · exact classifier_pair_left_range known knownLength pair classifier
  · exact victim_pair_left_range fullBits canonical pair victim

theorem proposed_pair_right_le_left (known fullBits : List Bool) :
    ∀ pair ∈ proposedPairs known fullBits,
      pair.2 ≤ pair.1 := by
  intro pair membership
  simp only [proposedPairs, List.mem_append] at membership
  rcases membership with classifier | victim
  · exact classifier_pair_right_le_left known pair classifier
  · exact victim_pair_right_le_left fullBits pair victim

private theorem operation_trace_length_le (start : Nat)
    (bits : List Bool) :
    (operationTrace start bits).length ≤ 2 * bits.length := by
  induction bits generalizing start with
  | nil => simp [operationTrace]
  | cons bit rest ih =>
    have tail := ih (2 * start + (if bit then 1 else 0))
    cases bit <;> simp [operationTrace, traceStep] at * <;> omega

private theorem operation_trace_append (start : Nat)
    (first second : List Bool) :
    operationTrace start (first ++ second) =
      operationTrace start first ++
        operationTrace (coefficient start first) second := by
  induction first generalizing start with
  | nil => simp [coefficient, operationTrace]
  | cons bit rest ih =>
    simp only [List.cons_append, operationTrace, coefficient,
      List.foldl_cons, List.append_assoc]
    rw [ih]
    rfl

private theorem operation_trace_left_ge_start (start : Nat)
    (bits : List Bool) :
    ∀ pair ∈ operationTrace start bits, start ≤ pair.1 := by
  induction bits generalizing start with
  | nil => simp [operationTrace]
  | cons bit rest ih =>
    let next := 2 * start + (if bit then 1 else 0)
    have tail := ih next
    intro pair membership
    simp only [operationTrace, List.mem_append] at membership
    rcases membership with current | later
    · cases bit <;> simp [traceStep] at current <;>
        rcases current with rfl | rfl <;> omega
    · have h := tail pair later
      have lower : start ≤ next := by
        dsimp [next]
        cases bit <;> simp <;> omega
      omega

private theorem operation_trace_left_lt_final (start : Nat)
    (bits : List Bool) (positive : 0 < start) :
    ∀ pair ∈ operationTrace start bits,
      pair.1 < coefficient start bits := by
  induction bits generalizing start with
  | nil => simp [operationTrace]
  | cons bit rest ih =>
    let next := 2 * start + (if bit then 1 else 0)
    have laterCoefficient := coefficient_ge_start next rest
    have tail := ih next (by dsimp [next]; omega)
    intro pair membership
    simp only [operationTrace, List.mem_append] at membership
    rcases membership with current | later
    · have final : coefficient start (bit :: rest) =
          coefficient next rest := by rfl
      cases bit <;> simp [traceStep] at current <;>
        rcases current with rfl | rfl <;>
          simp only [final] <;> dsimp [next] at * <;> omega
    · simpa only [coefficient, List.foldl_cons, next] using
        tail pair later

def targetedPair (value : Nat) (targeted : Bool) : Nat × Nat :=
  let branch := 2 * value + (if targeted then 1 else 0)
  (branch, branch)

theorem targeted_pair_absent_from_victim_trace
    (known later : List Bool) (actual targeted next : Bool)
    (different : actual ≠ targeted) :
    targetedPair (coefficient 1 known) targeted ∉
      operationTrace 1 (known ++ actual :: next :: later) := by
  let value := coefficient 1 known
  have positive : 0 < value := by
    have lower := coefficient_ge_start 1 known
    dsimp [value]
    omega
  intro membership
  rw [operation_trace_append] at membership
  rcases List.mem_append.mp membership with earlier | current
  · have old := operation_trace_left_lt_final 1 known (by decide)
      (targetedPair value targeted) earlier
    dsimp [targetedPair] at old
    cases targeted <;> simp at old <;> omega
  · cases actual <;> cases targeted
    · simp at different

    · simp only [operationTrace, List.mem_append] at current
      rcases current with firstStep | after
      · simp [targetedPair, traceStep] at firstStep
        omega
      · rcases after with nextStep | tail
        · cases next <;> simp [targetedPair, traceStep] at nextStep
          omega
        · have lower := operation_trace_left_ge_start
            (2 * (2 * value) + (if next then 1 else 0)) later
            (targetedPair value true) tail
          dsimp [targetedPair] at lower
          omega
    · have afterFirst :=
        operation_trace_left_ge_start (2 * value + 1) (next :: later)
      simp only [operationTrace, List.mem_append] at current
      rcases current with firstStep | after
      · simp [targetedPair, traceStep] at firstStep
        omega
      · have afterMembership :
            targetedPair value false ∈
              operationTrace (2 * value + 1) (next :: later) := by
          simpa [value, operationTrace] using after
        have lower := afterFirst (targetedPair value false) afterMembership
        dsimp [targetedPair] at lower
        omega
    · simp at different

def requiredClearPairs (known fullBits : List Bool)
    (targeted : Bool) : List (Nat × Nat) :=
  let value := coefficient 1 known
  operationTrace 1 fullBits ++
    [(value, value), (2 * value, 1), targetedPair value (!targeted)]

theorem targeted_pair_absent_from_required_clear
    (known later : List Bool) (actual targeted next : Bool)
    (different : actual ≠ targeted) :
    targetedPair (coefficient 1 known) targeted ∉
      requiredClearPairs known (known ++ actual :: next :: later) targeted := by
  let value := coefficient 1 known
  have positive : 0 < value := by
    have lower := coefficient_ge_start 1 known
    dsimp [value]
    omega
  intro membership
  simp only [requiredClearPairs, List.mem_append] at membership
  rcases membership with victim | extra
  · exact targeted_pair_absent_from_victim_trace known later
      actual targeted next different victim
  · simp only [List.mem_cons, List.not_mem_nil, or_false] at extra
    rcases extra with first | second | other
    · have h := congrArg Prod.fst first
      dsimp [targetedPair] at h
      cases targeted <;> simp at h <;> omega
    · have h := congrArg Prod.snd second
      dsimp [targetedPair] at h
      cases targeted
      · simp at h
      · simp at h
        omega
    · cases targeted
      · have h := congrArg Prod.fst other
        simp [targetedPair] at h
      · have h := congrArg Prod.fst other
        simp [targetedPair] at h

theorem known_prefix_pairs_in_victim
    (known later : List Bool) (actual next : Bool)
    (pair : Nat × Nat)
    (membership : pair ∈ operationTrace 1 known) :
    pair ∈ operationTrace 1 (known ++ actual :: next :: later) := by
  rw [operation_trace_append]
  exact List.mem_append_left _ membership

theorem required_clear_card_cap
    (known fullBits : List Bool) (targeted : Bool)
    (fullLength : fullBits.length = 124) :
    (requiredClearPairs known fullBits targeted).toFinset.card ≤ 264 := by
  have traceBound := operation_trace_length_le 1 fullBits
  have listBound :
      (requiredClearPairs known fullBits targeted).length ≤ 251 := by
    simp only [requiredClearPairs, List.length_append,
      List.length_cons, List.length_nil] at *
    omega
  exact (requiredClearPairs known fullBits targeted).toFinset_card_le.trans
    (by omega)

theorem required_clear_subset_proposed
    (known fullBits : List Bool) (targeted : Bool) :
    (requiredClearPairs known fullBits targeted).toFinset ⊆
      (proposedPairs known fullBits).toFinset := by
  intro pair membership
  have listed : pair ∈ requiredClearPairs known fullBits targeted := by
    simpa using membership
  simp only [requiredClearPairs, List.mem_append] at listed
  rcases listed with victim | extra
  · simp [proposedPairs, victim]
  · have inClassifier : pair ∈ classifierPairs known := by
      simp only [List.mem_cons, List.not_mem_nil, or_false] at extra
      rcases extra with rfl | rfl | rfl
      · simp [classifierPairs]
      · simp [classifierPairs]
      · cases targeted <;> simp [classifierPairs, targetedPair]
    simp [proposedPairs, inClassifier]

theorem targeted_pair_in_proposed
    (known fullBits : List Bool) (targeted : Bool) :
    targetedPair (coefficient 1 known) targeted ∈
      (proposedPairs known fullBits).toFinset := by
  have inClassifier :
      targetedPair (coefficient 1 known) targeted ∈
        classifierPairs known := by
    cases targeted <;> simp [classifierPairs, targetedPair]
  simp [proposedPairs, inClassifier]

theorem proposed_pair_card_cap (known fullBits : List Bool)
    (knownLength : known.length ≤ 122)
    (fullLength : fullBits.length = 124) :
    (proposedPairs known fullBits).toFinset.card ≤ callsPerTrial := by
  have first := operation_trace_length_le 1 known
  have second := operation_trace_length_le 1 fullBits
  have listBound :
      (proposedPairs known fullBits).length ≤ 496 := by
    simp only [proposedPairs, classifierPairs, List.length_append,
      List.length_cons, List.length_nil] at *
    omega
  exact (proposedPairs known fullBits).toFinset_card_le.trans
    (by simpa [Cryptopals.Fault66AdaptiveHazardBudget.callsPerTrial]
      using listBound)

theorem source_shaped_fresh_fraction
    (known fullBits : List Bool) (prior : Finset (Point × Point))
    (knownLength : known.length ≤ 122)
    (fullLength : fullBits.length = 124)
    (canonical : coefficient 1 fullBits < order)
    (priorCap : prior.card ≤ allocatedTrials * callsPerTrial)
    (safe : Nat) (safeCap : safe ≤ 264) :
    (order - 1) *
        Cryptopals.Fault66IdealPerPointNumerics.idealTotalMass safe ≤
      4097 * (((order - 1) -
        (Cryptopals.Fault66AdaptiveFreshnessMath.collisions
          (proposedPairs known fullBits).toFinset prior inputPair).card) *
        Cryptopals.Fault66IdealPerPointNumerics.idealSuccessMass safe) := by
  have pairRange :
      ∀ pair ∈ (proposedPairs known fullBits).toFinset,
        0 < pair.1 ∧ pair.1 < order := by
    intro pair membership
    exact proposed_pair_left_range known fullBits knownLength canonical
      pair (by simpa using membership)
  exact curve_fresh_success_fraction
    (proposedPairs known fullBits).toFinset prior pairRange
    (proposed_pair_card_cap known fullBits knownLength fullLength)
    priorCap safe safeCap

theorem source_shaped_ideal_trial_certificate
    (known later : List Bool) (actual targeted next : Bool)
    (prior : Finset (Point × Point))
    (different : actual ≠ targeted)
    (knownLength : known.length ≤ 122)
    (fullLength : (known ++ actual :: next :: later).length = 124)
    (canonical :
      coefficient 1 (known ++ actual :: next :: later) < order)
    (priorCap : prior.card ≤ allocatedTrials * callsPerTrial) :
    let fullBits := known ++ actual :: next :: later
    let safe := (requiredClearPairs known fullBits targeted).toFinset.card
    targetedPair (coefficient 1 known) targeted ∉
        requiredClearPairs known fullBits targeted ∧
      (order - 1) *
          Cryptopals.Fault66IdealPerPointNumerics.idealTotalMass safe ≤
        4097 * (((order - 1) -
          (Cryptopals.Fault66AdaptiveFreshnessMath.collisions
            (proposedPairs known fullBits).toFinset prior inputPair).card) *
          Cryptopals.Fault66IdealPerPointNumerics.idealSuccessMass safe) := by
  dsimp
  constructor
  · exact targeted_pair_absent_from_required_clear known later
      actual targeted next different
  · exact source_shaped_fresh_fraction known
      (known ++ actual :: next :: later) prior
      knownLength fullLength canonical priorCap _
      (required_clear_card_cap known
        (known ++ actual :: next :: later) targeted fullLength)

end Cryptopals.Fault66SourcePairEnvelope
