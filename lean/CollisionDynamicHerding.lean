import CollisionDynamicStreaming
import CollisionReliabilityPublic
import IntegerNewtonRoot
import Mathlib.Tactic.Ring

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionDynamicHerding

open CollisionJouxController CollisionDiamondController

def offline (population stride : Nat) (perLine : Nat → Nat)
    (compress : Fin population → Block → Fin population) (depth : Nat) (leaves : List (Fin population)) :
    CollisionReliabilityController.Report (Diamond (Fin population)) :=
  let fast := CollisionDynamicStreaming.build compress population stride perLine depth 0 leaves
  match fast.outcome with
  | some _ => fast
  | none =>
      let fallback := CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 compress 32 160) depth leaves 0
      ⟨fallback.outcome, fast.calls + fallback.calls⟩

theorem offline_certified (population stride : Nat) (perLine : Nat → Nat)
    (compress : Fin population → Block → Fin population) (depth : Nat) (leaves : List (Fin population))
    (diamond : Diamond (Fin population)) (returned : (offline population stride perLine compress depth leaves).outcome = some diamond) :
    diamond.levels.length = depth ∧ Certified compress leaves diamond.levels diamond.root := by
  cases fast : (CollisionDynamicStreaming.build compress population stride perLine depth 0 leaves).outcome with
  | none =>
      exact CollisionRetryDiamond.source_build_certified population 23 compress 32 160 depth leaves diamond
        (by simpa only [offline, fast] using returned)
  | some result =>
      have same : result = diamond := Option.some.inj (by simpa only [offline, fast] using returned)
      subst diamond
      exact CollisionDynamicStreaming.build_certified compress population stride perLine depth 0 leaves result fast

theorem fallback_success_preserved (population stride : Nat) (perLine : Nat → Nat)
    (compress : Fin population → Block → Fin population) (depth : Nat) (leaves : List (Fin population))
    (diamond : Diamond (Fin population))
    (returned : (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 compress 32 160) depth leaves 0).outcome = some diamond) :
    ∃ actual, (offline population stride perLine compress depth leaves).outcome = some actual := by
  cases fast : (CollisionDynamicStreaming.build compress population stride perLine depth 0 leaves).outcome with
  | none => exact ⟨diamond, by simpa only [offline, fast] using returned⟩
  | some actual => exact ⟨actual, by simp only [offline, fast]⟩

theorem offline_work (population : Nat) (sourceSize : population = 65536) (stride : Nat) (perLine : Nat → Nat)
    (compress : Fin population → Block → Fin population) (depth : Nat) (leaves : List (Fin population))
    (size : leaves.length = 2 ^ depth) :
    (offline population stride perLine compress depth leaves).calls ≤
      CollisionDynamicBuild.price stride perLine depth leaves.length +
        CollisionConstructionCosts.diamondMerges depth * (23 * (4 * population)) := by
  have fastWork := CollisionDynamicStreaming.build_work_price compress population stride perLine depth 0 leaves
  have fallbackWork := CollisionRetryDiamond.source_build_work population sourceSize 23 compress 32 160 depth leaves size
  cases fast : (CollisionDynamicStreaming.build compress population stride perLine depth 0 leaves).outcome with
  | none => simpa only [offline, fast] using Nat.add_le_add fastWork fallbackWork
  | some result => simpa only [offline, fast] using fastWork.trans (Nat.le_add_right _ _)

theorem certified_reveal_on_hit (population : Nat) (compress : Fin population → Block → Fin population)
    (initial : Fin population) (depth : Nat) (leaves : List (Fin population)) (diamond : Diamond (Fin population))
    (count : diamond.levels.length = depth) (certified : Certified compress leaves diamond.levels diamond.root)
    (prefixBlocks : List Block) (leaf : Fin population) (block : Block)
    (found : (CollisionHerdingController.bridge compress Fin.val initial prefixBlocks leaves
      (CollisionReliabilityPublic.herdingCandidates population leaves prefixBlocks)).hit = some (leaf, block)) :
    ∃ prediction, (CollisionHerdingController.reveal compress Fin.val initial leaves diamond prefixBlocks
      (CollisionReliabilityPublic.herdingCandidates population leaves prefixBlocks)).outcome = .ok prediction ∧
      CollisionReliabilityPublic.HerdingCorrect population compress initial depth prefixBlocks (diamond, prediction) := by
  obtain ⟨member, candidate, bridgeHit⟩ := CollisionHerdingController.bridge_sound compress Fin.val Fin.val_injective
    initial prefixBlocks leaves _ leaf block found
  obtain ⟨path, saved, length, width, reaches⟩ := CollisionDiamondPaths.certified_path compress Fin.val Fin.val_injective
    leaves diamond.levels diamond.root certified leaf member
  have messageLength : (prefixBlocks ++ [block] ++ path).length = prefixBlocks.length + 1 + diamond.levels.length := by
    simp only [List.length_append, List.length_cons, List.length_nil, length]
  have messageState : Joux.iterate compress initial (prefixBlocks ++ [block] ++ path) = diamond.root := by
    simpa only [List.append_assoc, List.cons_append, List.nil_append] using
      Herding.bridge_and_path_reach_commitment compress initial leaf diamond.root prefixBlocks path block bridgeHit reaches
  have digest : Joux.iterate compress initial
      ((prefixBlocks ++ [block] ++ path) ++ CollisionHerdingController.padding (prefixBlocks ++ [block] ++ path).length) =
      CollisionHerdingController.commitment compress diamond prefixBlocks.length := by
    rw [Joux.iterate_append, messageState, messageLength]
    rfl
  have checkedDigest : Joux.iterate compress initial
      ((prefixBlocks ++ [block] ++ path) ++ CollisionHerdingController.padding (prefixBlocks.length + 1 + diamond.levels.length)) =
      CollisionHerdingController.commitment compress diamond prefixBlocks.length := by
    simpa only [messageLength] using digest
  let prediction : CollisionHerdingController.Prediction (Fin population) :=
    ⟨prefixBlocks ++ [block] ++ path, CollisionHerdingController.commitment compress diamond prefixBlocks.length,
      leaf, block, prefixBlocks.length + 1 + diamond.levels.length⟩
  refine ⟨prediction, ?_, ?_⟩
  · simp only [CollisionHerdingController.reveal, found, saved, ne_eq, not_true_eq_false,
      messageLength, checkedDigest, ↓reduceIte, prediction]
  · refine ⟨?_, ?_, rfl, digest, ⟨path, rfl, length.trans count, width⟩, ?_⟩
    · simpa only [prediction, count] using messageLength
    · exact congrArg (fun value => prefixBlocks.length + 1 + value) count
    · intro prefixWidth
      have blockWidth := CollisionReliabilityPublic.herding_candidate_width population leaves prefixBlocks block candidate
      have messageWidth : CollisionByteMessages.UniformWidth 16 prediction.revealed := by
        intro value inside
        simp only [prediction, List.mem_append, List.mem_singleton] at inside
        rcases inside with (before | rfl) | after
        · exact prefixWidth value before
        · exact blockWidth
        · exact width value after
      constructor
      · rw [CollisionByteMessages.flatten_length 16 _ messageWidth, messageLength, count, Nat.mul_comm]
      · refine ⟨([block] ++ path).flatten, ?_⟩
        simp only [prediction, List.flatten_append, List.append_assoc]

def run (population stride : Nat) (perLine : Nat → Nat) (compress : Fin population → Block → Fin population)
    (initial : Fin population) (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) :
    Option (Diamond (Fin population) × CollisionHerdingController.Prediction (Fin population)) :=
  match (offline population stride perLine compress depth leaves).outcome with
  | none => none
  | some diamond => (CollisionHerdingController.reveal compress Fin.val initial leaves diamond prefixBlocks
      (CollisionReliabilityPublic.herdingCandidates population leaves prefixBlocks)).outcome.toOption.map (fun prediction => (diamond, prediction))

theorem run_returned (population stride : Nat) (perLine : Nat → Nat) (compress : Fin population → Block → Fin population)
    (initial : Fin population) (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block)
    (result : Diamond (Fin population) × CollisionHerdingController.Prediction (Fin population))
    (returned : run population stride perLine compress initial depth leaves prefixBlocks = some result) :
    (offline population stride perLine compress depth leaves).outcome = some result.1 ∧
      (CollisionHerdingController.reveal compress Fin.val initial leaves result.1 prefixBlocks
        (CollisionReliabilityPublic.herdingCandidates population leaves prefixBlocks)).outcome = .ok result.2 := by
  cases built : (offline population stride perLine compress depth leaves).outcome with
  | none => simp only [run, built] at returned; cases returned
  | some diamond =>
      cases revealed : (CollisionHerdingController.reveal compress Fin.val initial leaves diamond prefixBlocks
          (CollisionReliabilityPublic.herdingCandidates population leaves prefixBlocks)).outcome with
      | error failure => simp only [run, built, revealed, Except.toOption, Option.map_none] at returned; cases returned
      | ok prediction =>
          have same : (diamond, prediction) = result := by
            simpa only [run, built, revealed, Except.toOption, Option.map_some, Option.some.injEq] using returned
          subst result
          exact ⟨rfl, revealed⟩

theorem run_correct (population stride : Nat) (perLine : Nat → Nat) (compress : Fin population → Block → Fin population)
    (initial : Fin population) (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block)
    (result : Diamond (Fin population) × CollisionHerdingController.Prediction (Fin population))
    (returned : run population stride perLine compress initial depth leaves prefixBlocks = some result) :
    CollisionReliabilityPublic.HerdingCorrect population compress initial depth prefixBlocks result := by
  obtain ⟨built, revealed⟩ := run_returned population stride perLine compress initial depth leaves prefixBlocks result returned
  obtain ⟨leaf, block, path, found, _⟩ := CollisionReliabilityPublic.reveal_returned_shape compress Fin.val initial leaves
    result.1 prefixBlocks _ result.2 revealed
  obtain ⟨count, certified⟩ := offline_certified population stride perLine compress depth leaves result.1 built
  obtain ⟨prediction, predictionReturned, correct⟩ := certified_reveal_on_hit population compress initial depth leaves result.1
    count certified prefixBlocks leaf block found
  have same : prediction = result.2 := Except.ok.inj (predictionReturned.symm.trans revealed)
  simpa only [same] using correct

theorem baseline_success_preserved (population stride : Nat) (perLine : Nat → Nat)
    (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block)
    (result : Diamond (Fin population) × CollisionHerdingController.Prediction (Fin population))
    (returned : CollisionReliabilityPublic.herdingRun population compress initial depth leaves prefixBlocks = some result) :
    ∃ actual, run population stride perLine compress initial depth leaves prefixBlocks = some actual := by
  obtain ⟨oldBuilt, oldRevealed⟩ := CollisionReliabilityPublic.herding_returned population compress initial depth leaves prefixBlocks result returned
  obtain ⟨leaf, block, path, found, _⟩ := CollisionReliabilityPublic.reveal_returned_shape compress Fin.val initial leaves
    result.1 prefixBlocks _ result.2 oldRevealed
  obtain ⟨diamond, built⟩ := fallback_success_preserved population stride perLine compress depth leaves result.1 oldBuilt
  obtain ⟨count, certified⟩ := offline_certified population stride perLine compress depth leaves diamond built
  obtain ⟨prediction, revealed, _⟩ := certified_reveal_on_hit population compress initial depth leaves diamond count certified prefixBlocks leaf block found
  exact ⟨(diamond, prediction), by simp only [run, built, revealed, Except.toOption, Option.map_some]⟩

def perLine (population nodes : Nat) : Nat :=
  IntegerNewtonRoot.ceiling (CollisionProbabilityBudget.blockTrials (2 * population) nodes) 2

def maximum (population : Nat) : Nat := IntegerNewtonRoot.ceiling (2 * population) 2

theorem per_line_within_maximum (population nodes : Nat) (positiveNodes : 0 < nodes) :
    perLine population nodes ≤ maximum population := by
  apply (IntegerNewtonRoot.ceiling_le_iff _ 2 _ (by decide)).mpr
  exact (CollisionBridgeProbability.ceiling_at_most_population (2 * population) nodes positiveNodes).trans
    (IntegerNewtonRoot.ceiling_bounds (2 * population) 2 (by decide)).1

theorem per_line_covers (population nodes : Nat) (positiveNodes : 0 < nodes) :
    2 * population ≤ perLine population nodes ^ 2 * nodes := by
  have root := (IntegerNewtonRoot.ceiling_bounds (CollisionProbabilityBudget.blockTrials (2 * population) nodes) 2 (by decide)).1
  exact (CollisionProbabilityBudget.block_covers_population (2 * population) nodes positiveNodes).trans
    (Nat.mul_le_mul_right nodes root)

theorem ceiling_div_le (value divisor bound : Nat) (positive : 0 < divisor) (covered : value ≤ bound * divisor) :
    CollisionProbabilityBudget.blockTrials value divisor ≤ bound := by
  apply Nat.le_of_lt_succ
  apply (Nat.div_lt_iff_lt_mul positive).mpr
  rw [Nat.succ_mul]
  omega

theorem per_line_scale (population nodes factor : Nat) (positiveNodes : 0 < nodes)
    (positiveFactor : 0 < factor) (bounded : factor ≤ 4) :
    perLine population nodes ≤ 2 * perLine population (factor * nodes) := by
  have covers := per_line_covers population (factor * nodes) (Nat.mul_pos positiveFactor positiveNodes)
  have enough : 2 * population ≤ (2 * perLine population (factor * nodes)) ^ 2 * nodes := by
    calc
      _ ≤ perLine population (factor * nodes) ^ 2 * (factor * nodes) := covers
      _ ≤ perLine population (factor * nodes) ^ 2 * (4 * nodes) :=
        Nat.mul_le_mul_left _ (Nat.mul_le_mul_right nodes bounded)
      _ = _ := by ring
  exact (IntegerNewtonRoot.ceiling_le_iff _ 2 _ (by decide)).mpr
    (ceiling_div_le _ nodes _ positiveNodes enough)

theorem per_line_query_bound (population nodes : Nat) (positivePopulation : 0 < population) (positiveNodes : 0 < nodes) :
    perLine population nodes * nodes ≤ IntegerNewtonRoot.ceiling (2 * population * nodes) 2 + nodes := by
  let quotient := CollisionProbabilityBudget.blockTrials (2 * population) nodes
  have positiveQuotient := CollisionProbabilityBudget.block_positive (2 * population) nodes (by omega) positiveNodes
  have bounds := IntegerNewtonRoot.ceiling_bounds quotient 2 (by decide)
  change quotient ≤ perLine population nodes ^ 2 ∧
    (perLine population nodes = 0 ∨ (perLine population nodes - 1) ^ 2 < quotient) at bounds
  have positiveRoot : 0 < perLine population nodes := by
    by_contra absent
    have zero : perLine population nodes = 0 := by omega
    have upper := bounds.1
    simp only [zero, Nat.zero_pow (by decide : 0 < (2 : Nat))] at upper
    omega
  have lower : (perLine population nodes - 1) ^ 2 < quotient := by
    exact bounds.2.resolve_left (by omega)
  have floor : quotient * nodes ≤ 2 * population + nodes - 1 := Nat.div_mul_le_self _ _
  have minimal : (quotient - 1) * nodes < 2 * population := by
    rw [Nat.sub_mul, Nat.one_mul]
    omega
  have previous : (perLine population nodes - 1) ^ 2 * nodes < 2 * population :=
    (Nat.mul_le_mul_right nodes (show (perLine population nodes - 1) ^ 2 ≤ quotient - 1 by omega)).trans_lt minimal
  have scaled := Nat.mul_lt_mul_of_pos_right previous positiveNodes
  have square : ((perLine population nodes - 1) * nodes) ^ 2 < 2 * population * nodes := by
    convert scaled using 1
    ring
  have covers := (IntegerNewtonRoot.ceiling_bounds (2 * population * nodes) 2 (by decide)).1
  have smaller : (perLine population nodes - 1) * nodes < IntegerNewtonRoot.ceiling (2 * population * nodes) 2 := by
    by_contra absent
    have powered := Nat.pow_le_pow_left (Nat.le_of_not_gt absent) 2
    exact Nat.not_lt_of_ge (covers.trans powered) square
  have decomposition := congrArg (fun value : Nat => value * nodes)
    (show (perLine population nodes - 1) + 1 = perLine population nodes by omega)
  rw [Nat.add_mul, Nat.one_mul] at decomposition
  omega

theorem source_maximum : maximum 65536 = 363 := by
  exact IntegerNewtonRoot.ceiling_eq_of_bounds 131072 2 363 (by decide) (by decide +kernel) (by decide +kernel)

theorem quantum_admitted (population : Nat) (sourceSize : population = 65536) (task : Nat) (taskBound : task < 10)
    (current : List (Fin population)) (unique : current.Nodup) (within : current.length ≤ population) :
    CollisionDynamicBuild.Admitted population (maximum population) task current := by
  refine ⟨unique, within, ?_⟩
  subst population
  rw [source_maximum]
  omega

def quantumRun (population : Nat) (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) :=
  run population (maximum population) (perLine population) compress initial depth leaves prefixBlocks

/-- The continuing route keeps probing unmatched lines, with a finite
population-sized per-line cap. The stream exits as soon as all lines match. -/
def defaultRun (population : Nat) (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) :=
  run population population (fun _ => population) compress initial depth leaves prefixBlocks

theorem default_admitted (population : Nat) (sourceSize : population = 65536) (task : Nat) (taskBound : task < 10)
    (current : List (Fin population)) (unique : current.Nodup) (within : current.length ≤ population) :
    CollisionDynamicBuild.Admitted population population task current := by
  refine ⟨unique, within, ?_⟩
  subst population
  omega

theorem continuous_price (population depth : Nat) :
    CollisionDynamicBuild.price population (fun _ => population) depth (2 ^ depth) + 2 * population =
      population * 2 ^ (depth + 1) := by
  induction depth with
  | zero => simp [CollisionDynamicBuild.price, Nat.mul_comm]
  | succ depth ih =>
      have half : 2 ^ (depth + 1) / 2 = 2 ^ depth := by rw [Nat.pow_succ]; omega
      calc
        _ = population * 2 ^ (depth + 1) +
            (CollisionDynamicBuild.price population (fun _ => population) depth (2 ^ depth) + 2 * population) := by
          rw [CollisionDynamicBuild.price, Nat.min_self, half]
          ac_rfl
        _ = population * 2 ^ (depth + 1) + population * 2 ^ (depth + 1) := by rw [ih]
        _ = _ := by rw [Nat.pow_succ]; ring

theorem fast_price_four (population depth : Nat) :
    CollisionDynamicBuild.price (maximum population) (perLine population) depth (2 ^ depth) ≤
      4 * (perLine population (2 ^ depth) * 2 ^ depth) := by
  induction depth using Nat.strong_induction_on with
  | h depth ih =>
      cases depth with
      | zero => simp [CollisionDynamicBuild.price]
      | succ prior =>
          cases prior with
          | zero =>
              change min (maximum population) (perLine population 2) * 2 ≤ 4 * (perLine population 2 * 2)
              have clamp := Nat.min_le_right (maximum population) (perLine population 2)
              omega
          | succ rest =>
              let nodes := 2 ^ rest
              have positiveNodes : 0 < nodes := Nat.two_pow_pos _
              have half := per_line_scale population (2 * nodes) 2 (by omega) (by decide) (by decide)
              have quarter := per_line_scale population nodes 4 positiveNodes (by decide) (by decide)
              have remaining := ih rest (by omega)
              have count : 2 ^ (rest + 1 + 1) = 4 * nodes := by
                dsimp only [nodes]
                rw [Nat.pow_succ, Nat.pow_succ]
                ring
              have middle : (4 * nodes) / 2 = 2 * nodes := by omega
              have last : (2 * nodes) / 2 = nodes := by omega
              change CollisionDynamicBuild.price _ _ (rest + 1 + 1) (2 ^ (rest + 1 + 1)) ≤ _
              rw [count]
              simp only [CollisionDynamicBuild.price, middle, last]
              rw [← Nat.add_assoc]
              calc
                _ ≤ perLine population (4 * nodes) * (4 * nodes) + perLine population (2 * nodes) * (2 * nodes) +
                    4 * (perLine population nodes * nodes) := by
                  exact Nat.add_le_add (Nat.add_le_add
                    (Nat.mul_le_mul_right _ (Nat.min_le_right _ _))
                    (Nat.mul_le_mul_right _ (Nat.min_le_right _ _))) remaining
                _ ≤ perLine population (4 * nodes) * (4 * nodes) + (2 * perLine population (4 * nodes)) * (2 * nodes) +
                    4 * ((2 * perLine population (4 * nodes)) * nodes) := by
                  have halfBound : perLine population (2 * nodes) ≤ 2 * perLine population (4 * nodes) := by
                    simpa only [show (2 : Nat) * (2 * nodes) = 4 * nodes by omega] using half
                  exact Nat.add_le_add (Nat.add_le_add (le_refl _) (Nat.mul_le_mul_right _ halfBound))
                    (Nat.mul_le_mul_left 4 (Nat.mul_le_mul_right nodes quarter))
                _ = _ := by ring

theorem fast_query_bound (population : Nat) (positivePopulation : 0 < population)
    (compress : Fin population → Block → Fin population) (depth : Nat) (leaves : List (Fin population))
    (size : leaves.length = 2 ^ depth) :
    (CollisionDynamicStreaming.build compress population (maximum population) (perLine population) depth 0 leaves).calls ≤
      4 * (IntegerNewtonRoot.ceiling (2 * population * 2 ^ depth) 2 + 2 ^ depth) := by
  have actual := CollisionDynamicStreaming.build_work_price compress population (maximum population) (perLine population) depth 0 leaves
  rw [size] at actual
  exact (actual.trans (fast_price_four population depth)).trans
    (Nat.mul_le_mul_left 4 (per_line_query_bound population (2 ^ depth) positivePopulation (Nat.two_pow_pos _)))

def completeQueries (population stride : Nat) (perLine : Nat → Nat) (compress : Fin population → Block → Fin population)
    (initial : Fin population) (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) : Nat :=
  let prepared := offline population stride perLine compress depth leaves
  prepared.calls + match prepared.outcome with
    | none => 0
    | some diamond => 2 + (CollisionHerdingController.reveal compress Fin.val initial leaves diamond prefixBlocks
        (CollisionReliabilityPublic.herdingCandidates population leaves prefixBlocks)).calls

theorem complete_query_bound (population : Nat) (sourceSize : population = 65536) (stride : Nat) (perLine : Nat → Nat)
    (compress : Fin population → Block → Fin population) (initial : Fin population) (depth : Nat)
    (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth) (prefixBlocks : List Block) :
    completeQueries population stride perLine compress initial depth leaves prefixBlocks ≤
      CollisionDynamicBuild.price stride perLine depth leaves.length +
        CollisionConstructionCosts.diamondMerges depth * (23 * (4 * population)) +
        2 * prefixBlocks.length + (CollisionReliabilityPublic.herdingCandidates population leaves prefixBlocks).length + depth + 4 := by
  have offlineBound := offline_work population sourceSize stride perLine compress depth leaves size
  cases built : (offline population stride perLine compress depth leaves).outcome with
  | none => simp only [completeQueries, built]; omega
  | some diamond =>
      have count := (offline_certified population stride perLine compress depth leaves diamond built).1
      have onlineBound := CollisionHerdingController.reveal_work_bound compress Fin.val Fin.val_injective initial leaves diamond
        prefixBlocks (CollisionReliabilityPublic.herdingCandidates population leaves prefixBlocks)
      rw [count] at onlineBound
      simp only [completeQueries, built]
      omega

theorem default_complete_query_bound (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (initial : Fin population) (depth : Nat)
    (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth) (prefixBlocks : List Block) :
    completeQueries population population (fun _ => population) compress initial depth leaves prefixBlocks + 2 * population ≤
      population * 2 ^ (depth + 1) + CollisionConstructionCosts.diamondMerges depth * (23 * (4 * population)) +
        2 * prefixBlocks.length + (CollisionReliabilityPublic.herdingCandidates population leaves prefixBlocks).length + depth + 4 := by
  have bound := complete_query_bound population sourceSize population (fun _ => population) compress initial depth leaves size prefixBlocks
  rw [size] at bound
  have price := continuous_price population depth
  omega

variable {Universe : Type} [Fintype Universe]

noncomputable def failure (population stride : Nat) (perLine : Nat → Nat)
    (compress : Universe → Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) : Finset Universe :=
  CollisionReliabilityPublic.wrongOrNone (fun sample => run population stride perLine (compress sample) initial depth leaves prefixBlocks)
    (fun sample => CollisionReliabilityPublic.HerdingCorrect population (compress sample) initial depth prefixBlocks)

theorem failure_subset (population stride : Nat) (perLine : Nat → Nat)
    (compress : Universe → Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) :
    failure population stride perLine compress initial depth leaves prefixBlocks ⊆
      CollisionReliabilityPublic.herdingFailure population compress initial depth leaves prefixBlocks := by
  intro sample member
  have absent := (CollisionReliabilityPublic.wrong_or_none_iff _ _
    (fun value result returned => run_correct population stride perLine (compress value) initial depth leaves prefixBlocks result returned) sample).mp member
  apply (CollisionReliabilityPublic.wrong_or_none_iff _ _
    (fun value result returned => CollisionReliabilityPublic.herding_run_correct population (compress value) initial depth leaves prefixBlocks result returned) sample).mpr
  cases old : CollisionReliabilityPublic.herdingRun population (compress sample) initial depth leaves prefixBlocks with
  | none => rfl
  | some result =>
      obtain ⟨actual, actualReturned⟩ := baseline_success_preserved population stride perLine (compress sample) initial depth leaves prefixBlocks result old
      rw [absent] at actualReturned
      cases actualReturned

set_option maxRecDepth 4096 in
theorem failure_count [DecidableEq Universe] (population : Nat) (sourceSize : population = 65536)
    (stride : Nat) (perLine : Nat → Nat) (compress : Universe → Fin population → Block → Fin population)
    (initial : Fin population) (depth : Nat) (depthBound : depth ≤ 10) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64)
    (offlineModel : CollisionRequestDiamond.FreshModel population compress depth leaves)
    (onlineModel : CollisionReliabilityPublic.BridgeFreshModel population compress
      (fun sample => CollisionReliabilityPublic.herdingContext population sourceSize (compress sample) initial depth leaves size prefixBlocks paddingFits)) :
    (failure population stride perLine compress initial depth leaves prefixBlocks).card * 2 ^ 128 ≤ Fintype.card Universe := by
  exact (Nat.mul_le_mul_right _ (Finset.card_le_card (failure_subset population stride perLine compress initial depth leaves prefixBlocks))).trans
    (CollisionReliabilityPublic.herding_failure_count population sourceSize compress initial depth depthBound leaves size prefixBlocks paddingFits offlineModel onlineModel)

theorem failure_probability [DecidableEq Universe] [Nonempty Universe]
    (population : Nat) (sourceSize : population = 65536) (stride : Nat) (perLine : Nat → Nat)
    (compress : Universe → Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (depthBound : depth ≤ 10) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64)
    (offlineModel : CollisionRequestDiamond.FreshModel population compress depth leaves)
    (onlineModel : CollisionReliabilityPublic.BridgeFreshModel population compress
      (fun sample => CollisionReliabilityPublic.herdingContext population sourceSize (compress sample) initial depth leaves size prefixBlocks paddingFits)) :
    ((failure population stride perLine compress initial depth leaves prefixBlocks).card : Rat) /
      (Fintype.card Universe : Rat) ≤ 1 / (2 : Rat) ^ 128 :=
  CollisionReliabilityPublic.count_probability _
    (failure_count population sourceSize stride perLine compress initial depth depthBound leaves size prefixBlocks paddingFits offlineModel onlineModel)

theorem default_failure_probability [DecidableEq Universe] [Nonempty Universe]
    (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (depthBound : depth ≤ 10) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64)
    (offlineModel : CollisionRequestDiamond.FreshModel population compress depth leaves)
    (onlineModel : CollisionReliabilityPublic.BridgeFreshModel population compress
      (fun sample => CollisionReliabilityPublic.herdingContext population sourceSize (compress sample) initial depth leaves size prefixBlocks paddingFits)) :
    ((CollisionReliabilityPublic.wrongOrNone
      (fun sample => defaultRun population (compress sample) initial depth leaves prefixBlocks)
      (fun sample => CollisionReliabilityPublic.HerdingCorrect population (compress sample) initial depth prefixBlocks)).card : Rat) /
      (Fintype.card Universe : Rat) ≤ 1 / (2 : Rat) ^ 128 :=
  failure_probability population sourceSize population (fun _ => population) compress initial depth depthBound leaves size
    prefixBlocks paddingFits offlineModel onlineModel

end Cryptopals.CollisionDynamicHerding
