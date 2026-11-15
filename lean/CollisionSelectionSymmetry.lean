import CollisionUniformCounting
import CollisionCacheRepresentation
import CollisionCrossController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionSelectionSymmetry

variable {Sample : Type} [Fintype Sample]

def selectionFiber (population : Nat) (select : Sample → Option (Fin population))
    (value : Fin population) : Finset Sample :=
  Finset.univ.filter (fun sample => select sample = some value)

/-- Restrict a permutation of the entire sample space to a selected-value
fiber. Equivariance, not an assumed uniform selected parent, is the premise. -/
noncomputable def selectionFiberEquiv (population : Nat) (select : Sample → Option (Fin population))
    (labels : Fin population ≃ Fin population) (action : Sample ≃ Sample)
    (equivariant : ∀ sample, select (action sample) = (select sample).map labels)
    (value : Fin population) :
    {sample : Sample // select sample = some value} ≃
      {sample : Sample // select sample = some (labels value)} := by
  classical
  exact {
    toFun := fun sample => ⟨action sample.val, by simpa [sample.property] using equivariant sample.val⟩
    invFun := fun sample => ⟨action.symm sample.val, by
      have mapped : (select (action.symm sample.val)).map labels = some (labels value) := by
        rw [← equivariant, action.apply_symm_apply]
        exact sample.property
      cases chosen : select (action.symm sample.val) with
      | none => simp [chosen] at mapped
      | some earlier =>
          have same : labels earlier = labels value := by simpa [chosen] using mapped
          simpa only [Option.some.injEq] using labels.injective same⟩
    left_inv := by intro sample; apply Subtype.ext; exact action.symm_apply_apply sample.val
    right_inv := by intro sample; apply Subtype.ext; exact action.apply_symm_apply sample.val }

theorem selection_fibers_equal (population : Nat) (select : Sample → Option (Fin population))
    (action : (Fin population ≃ Fin population) → (Sample ≃ Sample))
    (equivariant : ∀ labels sample, select (action labels sample) = (select sample).map labels)
    (left right : Fin population) :
    (selectionFiber population select left).card = (selectionFiber population select right).card := by
  classical
  have equal := Fintype.card_congr (selectionFiberEquiv population select (Equiv.swap left right)
    (action (Equiv.swap left right)) (equivariant _) left)
  simpa [Fintype.card_subtype, selectionFiber] using equal

theorem all_fibers_fit (population : Nat) (select : Sample → Option (Fin population)) :
    (∑ value : Fin population, (selectionFiber population select value).card) ≤ Fintype.card Sample := by
  classical
  let Bundle := Σ value : Fin population, {sample : Sample // select sample = some value}
  have injective : Function.Injective (fun pair : Bundle => pair.2.val) := by
    rintro ⟨leftValue, left, leftHit⟩ ⟨rightValue, right, rightHit⟩ equal
    dsimp at equal
    subst right
    have same : leftValue = rightValue := Option.some.inj (leftHit.symm.trans rightHit)
    subst rightValue
    rfl
  have count := Fintype.card_le_of_injective _ injective
  simpa [Bundle, Fintype.card_sigma, Fintype.card_subtype, selectionFiber] using count

def rejectedSelection (population : Nat) (select : Sample → Option (Fin population))
    (forbidden : Finset (Fin population)) : Finset Sample :=
  Finset.univ.filter (fun sample => ∃ value ∈ forbidden, select sample = some value)

theorem rejected_selection_union [DecidableEq Sample] (population : Nat) (select : Sample → Option (Fin population))
    (forbidden : Finset (Fin population)) :
    rejectedSelection population select forbidden = forbidden.biUnion (selectionFiber population select) := by
  classical
  ext sample
  simp [rejectedSelection, selectionFiber]

/-- Exact finite-uniform bound for selection into previously used parents.
The selector may fail and its success probability need not be known. -/
theorem rejected_selection_scaled (population : Nat) (select : Sample → Option (Fin population))
    (action : (Fin population ≃ Fin population) → (Sample ≃ Sample))
    (equivariant : ∀ labels sample, select (action labels sample) = (select sample).map labels)
    (forbidden : Finset (Fin population)) :
    population * (rejectedSelection population select forbidden).card ≤ forbidden.card * Fintype.card Sample := by
  classical
  by_cases positive : 0 < population
  · let reference : Fin population := ⟨0, positive⟩
    let weight := (selectionFiber population select reference).card
    have uniform : ∀ value : Fin population, (selectionFiber population select value).card = weight :=
      fun value => selection_fibers_equal population select action equivariant value reference
    have total : population * weight ≤ Fintype.card Sample := by
      simpa [uniform] using all_fibers_fit population select
    have rejected : (rejectedSelection population select forbidden).card ≤ forbidden.card * weight := by
      rw [rejected_selection_union]
      calc
        _ ≤ ∑ value ∈ forbidden, (selectionFiber population select value).card := Finset.card_biUnion_le
        _ = forbidden.card * weight := by simp [uniform]
    calc
      _ ≤ population * (forbidden.card * weight) := Nat.mul_le_mul_left _ rejected
      _ = forbidden.card * (population * weight) := by ac_rfl
      _ ≤ _ := Nat.mul_le_mul_left _ total
  · have zero : population = 0 := by omega
    subst population
    simp

variable {Input Output : Type} [DecidableEq Output]

def relabelTriple (labels : Output ≃ Output) (triple : Input × Input × Output) : Input × Input × Output :=
  (triple.1, triple.2.1, labels triple.2.2)

theorem relabeled_cache_query (encode : Output → Nat) (injective : Function.Injective encode)
    (labels : Output ≃ Output) (entries : List (Input × Output)) (output : Output) :
    CollisionCacheRepresentation.buildCache (fun _ => none)
      (entries.map (fun entry => (entry.1, encode (labels entry.2)))) (encode (labels output)) =
    CollisionCacheRepresentation.buildCache (fun _ => none)
      (entries.map (fun entry => (entry.1, encode entry.2))) (encode output) := by
  have first := CollisionCacheRepresentation.indexed_cache_equivalent (fun value => encode (labels value))
    (injective.comp labels.injective) entries output
  have second := CollisionCacheRepresentation.indexed_cache_equivalent encode injective entries output
  exact first.trans second.symm

omit [DecidableEq Output] in
theorem scan_relabel (rightMap : Input → Output) (encode : Output → Nat)
    (labels : Output ≃ Output) (oldTable newTable : Nat → Option Input)
    (same : ∀ output, newTable (encode (labels output)) = oldTable (encode output))
    (candidates : List Input) :
    (CollisionCrossController.scan (fun input => labels (rightMap input)) encode newTable candidates).hit =
      (CollisionCrossController.scan rightMap encode oldTable candidates).hit.map (relabelTriple labels) := by
  induction candidates with
  | nil => rfl
  | cons current rest ih =>
      simp only [CollisionCrossController.scan, same]
      cases matched : oldTable (encode (rightMap current)) with
      | some earlier => rfl
      | none => exact ih

theorem search_relabel (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (labels : Output ≃ Output) (lefts rights : List Input) :
    (CollisionCrossController.search (fun input => labels (leftMap input))
      (fun input => labels (rightMap input)) encode lefts rights).hit =
      (CollisionCrossController.search leftMap rightMap encode lefts rights).hit.map (relabelTriple labels) := by
  apply scan_relabel
  intro output
  simpa only [List.map_map, Function.comp_def] using relabeled_cache_query encode injective labels
    (lefts.map (fun input => (input, leftMap input))) output

theorem batches_relabel (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (labels : Output ≃ Output)
    (lefts rights : Nat → List Input) (counts : List Nat) :
    (CollisionCrossController.batches (fun input => labels (leftMap input))
      (fun input => labels (rightMap input)) encode lefts rights counts).hit =
      (CollisionCrossController.batches leftMap rightMap encode lefts rights counts).hit.map (relabelTriple labels) := by
  induction counts with
  | nil => rfl
  | cons count rest ih =>
      have same := search_relabel leftMap rightMap encode injective labels (lefts count) (rights count)
      cases found : (CollisionCrossController.search leftMap rightMap encode (lefts count) (rights count)).hit with
      | none =>
          have empty : (CollisionCrossController.search (fun input => labels (leftMap input))
              (fun input => labels (rightMap input)) encode (lefts count) (rights count)).hit = none := by
            simpa only [found, Option.map_none] using same
          simpa only [CollisionCrossController.batches, empty, found] using ih
      | some triple =>
          have hit : (CollisionCrossController.search (fun input => labels (leftMap input))
              (fun input => labels (rightMap input)) encode (lefts count) (rights count)).hit =
              some (relabelTriple labels triple) := by simpa only [found, Option.map_some] using same
          simp only [CollisionCrossController.batches, hit, found, Option.map_some]

def streamAction (population indices : Nat) (labels : Fin population ≃ Fin population) :
    ((Fin indices → Fin population) × (Fin indices → Fin population)) ≃
      ((Fin indices → Fin population) × (Fin indices → Fin population)) :=
  Equiv.prodCongr (Equiv.arrowCongr (Equiv.refl _) labels) (Equiv.arrowCongr (Equiv.refl _) labels)

def sampledSelect (population indices : Nat) (lefts rights : Nat → List (Fin indices)) (counts : List Nat)
    (draw : (Fin indices → Fin population) × (Fin indices → Fin population)) : Option (Fin population) :=
  (CollisionCrossController.batches draw.1 draw.2 Fin.val lefts rights counts).hit.map (fun triple => triple.2.2)

theorem sampled_select_equivariant (population indices : Nat)
    (lefts rights : Nat → List (Fin indices)) (counts : List Nat)
    (labels : Fin population ≃ Fin population)
    (draw : (Fin indices → Fin population) × (Fin indices → Fin population)) :
    sampledSelect population indices lefts rights counts (streamAction population indices labels draw) =
      (sampledSelect population indices lefts rights counts draw).map labels := by
  change (CollisionCrossController.batches (fun input => labels (draw.1 input))
      (fun input => labels (draw.2 input)) Fin.val lefts rights counts).hit.map (fun triple => triple.2.2) = _
  rw [batches_relabel draw.1 draw.2 Fin.val Fin.val_injective labels]
  simp only [sampledSelect, Option.map_map, Function.comp_def, relabelTriple]

theorem sampled_rejection_scaled (population indices : Nat)
    (lefts rights : Nat → List (Fin indices)) (counts : List Nat) (forbidden : Finset (Fin population)) :
    population * (rejectedSelection population (sampledSelect population indices lefts rights counts) forbidden).card ≤
      forbidden.card * population ^ (indices + indices) := by
  have bound := rejected_selection_scaled population (sampledSelect population indices lefts rights counts)
    (streamAction population indices) (sampled_select_equivariant population indices lefts rights counts) forbidden
  simpa only [Fintype.card_prod, Fintype.card_fun, Fintype.card_fin, Nat.pow_add] using bound

def exhaustedSelection (population indices : Nat) (lefts rights : Nat → List (Fin indices))
    (counts : List Nat) : Finset ((Fin indices → Fin population) × (Fin indices → Fin population)) :=
  Finset.univ.filter (fun draw => sampledSelect population indices lefts rights counts draw = none)

/-- A batch that covers every coordinate suffices even when earlier batches
reuse prefixes. No new independence is assigned to those repeated queries. -/
theorem sampled_exhaustion_scaled (population : Nat) (sourceSize : population = 65536)
    (lefts rights : Nat → List (Fin population)) (counts : List Nat) (terminal : Nat)
    (included : terminal ∈ counts) (allLeft : ∀ index, index ∈ lefts terminal)
    (allRight : ∀ index, index ∈ rights terminal) :
    population * (exhaustedSelection population population lefts rights counts).card ≤
      241 * population ^ (population + population) := by
  classical
  have restricted := Fintype.card_subtype_mono
    (fun draw : (Fin population → Fin population) × (Fin population → Fin population) =>
      sampledSelect population population lefts rights counts draw = none)
    (fun draw => ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex) (by
      intro draw failed leftIndex rightIndex
      have empty : (CollisionCrossController.batches draw.1 draw.2 Fin.val lefts rights counts).hit = none := by
        simpa only [sampledSelect, Option.map_eq_none_iff] using failed
      exact (CollisionCrossController.batches_failure_iff draw.1 draw.2 Fin.val Fin.val_injective lefts rights counts).mp
        empty terminal included leftIndex (allLeft leftIndex) rightIndex (allRight rightIndex))
  have count : (exhaustedSelection population population lefts rights counts).card ≤
      Fintype.card {draw : (Fin population → Fin population) × (Fin population → Fin population) //
        ∀ leftIndex rightIndex, draw.1 leftIndex ≠ draw.2 rightIndex} := by
    simpa only [exhaustedSelection, Fintype.card_subtype] using restricted
  exact (Nat.mul_le_mul_left _ count).trans (CollisionUniformCounting.source_square_exhaustion_scaled population sourceSize)

def attemptFailure (population : Nat) (lefts rights : Nat → List (Fin population))
    (counts : List Nat) (forbidden : Finset (Fin population)) :
    Finset ((Fin population → Fin population) × (Fin population → Fin population)) :=
  exhaustedSelection population population lefts rights counts ∪
    rejectedSelection population (sampledSelect population population lefts rights counts) forbidden

theorem attempt_failure_scaled (population : Nat) (sourceSize : population = 65536)
    (lefts rights : Nat → List (Fin population)) (counts : List Nat) (terminal : Nat)
    (included : terminal ∈ counts) (allLeft : ∀ index, index ∈ lefts terminal)
    (allRight : ∀ index, index ∈ rights terminal) (forbidden : Finset (Fin population)) :
    population * (attemptFailure population lefts rights counts forbidden).card ≤
      (241 + forbidden.card) * population ^ (population + population) := by
  have exhaustion := sampled_exhaustion_scaled population sourceSize lefts rights counts terminal included allLeft allRight
  have duplicate := sampled_rejection_scaled population population lefts rights counts forbidden
  calc
    _ ≤ population * ((exhaustedSelection population population lefts rights counts).card +
        (rejectedSelection population (sampledSelect population population lefts rights counts) forbidden).card) :=
      Nat.mul_le_mul_left _ (Finset.card_union_le _ _)
    _ = population * (exhaustedSelection population population lefts rights counts).card +
        population * (rejectedSelection population (sampledSelect population population lefts rights counts) forbidden).card :=
      Nat.mul_add _ _ _
    _ ≤ 241 * population ^ (population + population) + forbidden.card * population ^ (population + population) :=
      Nat.add_le_add exhaustion duplicate
    _ = _ := (Nat.add_mul _ _ _).symm

/-- The actual source search plus duplicate-parent guard has a six-bit
per-attempt failure rate in the explicit uniform-stream model. -/
theorem source_attempt_rate6 (population : Nat) (sourceSize : population = 65536)
    (lefts rights : Nat → List (Fin population)) (counts : List Nat) (terminal : Nat)
    (included : terminal ∈ counts) (allLeft : ∀ index, index ∈ lefts terminal)
    (allRight : ∀ index, index ∈ rights terminal) (forbidden : Finset (Fin population))
    (seenBound : forbidden.card ≤ 511) :
    2 ^ 6 * (attemptFailure population lefts rights counts forbidden).card ≤ population ^ (population + population) := by
  have bound := attempt_failure_scaled population sourceSize lefts rights counts terminal included allLeft allRight forbidden
  have allowance : 2 ^ 6 * (241 + forbidden.card) ≤ population := by omega
  have scaled : population * (2 ^ 6 * (attemptFailure population lefts rights counts forbidden).card) ≤
      population * population ^ (population + population) := by
    calc
      _ = 2 ^ 6 * (population * (attemptFailure population lefts rights counts forbidden).card) := by ac_rfl
      _ ≤ 2 ^ 6 * ((241 + forbidden.card) * population ^ (population + population)) := Nat.mul_le_mul_left _ bound
      _ = (2 ^ 6 * (241 + forbidden.card)) * population ^ (population + population) := by ac_rfl
      _ ≤ _ := Nat.mul_le_mul_right _ allowance
  exact Nat.le_of_mul_le_mul_left scaled (by omega)

def sourceLists (population count : Nat) : List (Fin population) := (List.finRange population).take count

theorem source_terminal_coverage (population : Nat) (sourceSize : population = 65536) :
    population ∈ CollisionSearchSchedule.budgets 256 9 ∧ ∀ index, index ∈ sourceLists population population := by
  constructor
  · rw [sourceSize]
    decide +kernel
  · intro index
    have length : (List.finRange population).length = population := by simp
    simp only [sourceLists, ← length, List.take_length]
    simp

theorem manual_attempt_rate6 (population : Nat) (sourceSize : population = 65536)
    (forbidden : Finset (Fin population)) (seenBound : forbidden.card ≤ 511) :
    2 ^ 6 * (attemptFailure population (sourceLists population) (sourceLists population)
      (CollisionSearchSchedule.budgets 256 9) forbidden).card ≤ population ^ (population + population) := by
  have coverage := source_terminal_coverage population sourceSize
  exact source_attempt_rate6 population sourceSize (sourceLists population) (sourceLists population)
    (CollisionSearchSchedule.budgets 256 9) population coverage.1 coverage.2 coverage.2 forbidden seenBound

end Cryptopals.CollisionSelectionSymmetry
