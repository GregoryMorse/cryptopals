import CollisionSelectionSymmetry
import CollisionCounterEncoding

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionReliabilityController

structure Report (Value : Type) where
  outcome : Option Value
  calls : Nat

variable {Value : Type}

/-- Each index denotes a different attempt. Calls from rejected attempts
are retained rather than being replaced by the last attempt's counter. -/
def retry (run : Nat → Report Value) : Nat → Nat → Report Value
  | 0, _ => ⟨none, 0⟩
  | count + 1, start =>
      let first := run start
      match first.outcome with
      | some _ => first
      | none =>
          let rest := retry run count (start + 1)
          ⟨rest.outcome, first.calls + rest.calls⟩

theorem retry_origin (run : Nat → Report Value) (count start : Nat) (value : Value)
    (found : (retry run count start).outcome = some value) :
    ∃ offset < count, (run (start + offset)).outcome = some value := by
  induction count generalizing start with
  | zero => simp [retry] at found
  | succ count ih =>
      cases first : (run start).outcome with
      | some earlier =>
          have same : earlier = value := by simpa [retry, first] using found
          exact ⟨0, by omega, by simpa [same] using first⟩
      | none =>
          have later : (retry run count (start + 1)).outcome = some value := by simpa [retry, first] using found
          obtain ⟨offset, within, hit⟩ := ih (start + 1) later
          exact ⟨offset + 1, by omega, by simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using hit⟩

theorem retry_failure_iff (run : Nat → Report Value) (count start : Nat) :
    (retry run count start).outcome = none ↔ ∀ offset < count, (run (start + offset)).outcome = none := by
  induction count generalizing start with
  | zero => simp [retry]
  | succ count ih =>
      cases first : (run start).outcome with
      | some value =>
          constructor
          · simp [retry, first]
          · intro allFailed
            have impossible := allFailed 0 (by omega)
            simp [first] at impossible
      | none =>
          constructor
          · intro failed offset within
            have later : (retry run count (start + 1)).outcome = none := by simpa [retry, first] using failed
            cases offset with
            | zero => simpa using first
            | succ offset =>
                simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using (ih (start + 1)).mp later offset (by omega)
          · intro allFailed
            have later : (retry run count (start + 1)).outcome = none := (ih (start + 1)).mpr (by
              intro offset within
              simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using allFailed (offset + 1) (by omega))
            simpa [retry, first] using later

theorem retry_work_bound (run : Nat → Report Value) (count start cap : Nat)
    (each : ∀ offset < count, (run (start + offset)).calls ≤ cap) :
    (retry run count start).calls ≤ count * cap := by
  induction count generalizing start with
  | zero => simp [retry]
  | succ count ih =>
      have firstBound : (run start).calls ≤ cap := by simpa using each 0 (by omega)
      have remaining : (retry run count (start + 1)).calls ≤ count * cap := ih (start + 1) (by
        intro offset within
        simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using each (offset + 1) (by omega))
      cases first : (run start).outcome with
      | some value =>
          simpa [retry, first] using firstBound.trans (show cap ≤ (count + 1) * cap by rw [Nat.succ_mul]; omega)
      | none =>
          simpa [retry, first, Nat.succ_mul, Nat.add_comm] using Nat.add_le_add firstBound remaining

theorem retry_sound (run : Nat → Report Value) (count start : Nat) (valid : Value → Prop)
    (each : ∀ offset < count, ∀ value, (run (start + offset)).outcome = some value → valid value)
    (value : Value) (found : (retry run count start).outcome = some value) : valid value := by
  obtain ⟨offset, within, hit⟩ := retry_origin run count start value found
  exact each offset within value hit

def packed (width group index : Nat) : Nat := group * width + index

theorem packed_bound (width groups group index : Nat) (groupWithin : group < groups) (indexWithin : index < width) :
    packed width group index < groups * width := by
  calc
    _ < group * width + width := Nat.add_lt_add_left indexWithin _
    _ = (group + 1) * width := (Nat.succ_mul _ _).symm
    _ ≤ _ := Nat.mul_le_mul_right _ (by omega)

theorem packed_injective (width leftGroup rightGroup leftIndex rightIndex : Nat)
    (leftWithin : leftIndex < width) (rightWithin : rightIndex < width)
    (same : packed width leftGroup leftIndex = packed width rightGroup rightIndex) :
    leftGroup = rightGroup ∧ leftIndex = rightIndex := by
  have groupsEqual : leftGroup = rightGroup := by
    rcases lt_trichotomy leftGroup rightGroup with less | equal | more
    · have smaller : packed width leftGroup leftIndex < packed width rightGroup rightIndex := by
        calc
          _ < rightGroup * width := packed_bound width rightGroup leftGroup leftIndex less leftWithin
          _ ≤ _ := Nat.le_add_right _ _
      omega
    · exact equal
    · have smaller : packed width rightGroup rightIndex < packed width leftGroup leftIndex := by
        calc
          _ < leftGroup * width := packed_bound width leftGroup rightGroup rightIndex more rightWithin
          _ ≤ _ := Nat.le_add_right _ _
      omega
  constructor
  · exact groupsEqual
  · unfold packed at same
    rw [groupsEqual] at same
    omega

def freshCounter (width retries task attempt index : Nat) : Nat := packed width (packed retries task attempt) index

theorem fresh_counter_bound (width retries tasks task attempt index : Nat)
    (taskWithin : task < tasks) (attemptWithin : attempt < retries) (indexWithin : index < width) :
    freshCounter width retries task attempt index < tasks * retries * width :=
  packed_bound width (tasks * retries) (packed retries task attempt) index
    (packed_bound retries tasks task attempt taskWithin attemptWithin) indexWithin

theorem fresh_counter_injective (width retries leftTask rightTask leftAttempt rightAttempt leftIndex rightIndex : Nat)
    (leftAttemptWithin : leftAttempt < retries) (rightAttemptWithin : rightAttempt < retries)
    (leftIndexWithin : leftIndex < width) (rightIndexWithin : rightIndex < width)
    (same : freshCounter width retries leftTask leftAttempt leftIndex =
      freshCounter width retries rightTask rightAttempt rightIndex) :
    leftTask = rightTask ∧ leftAttempt = rightAttempt ∧ leftIndex = rightIndex := by
  obtain ⟨sameGroup, sameIndex⟩ := packed_injective width _ _ leftIndex rightIndex leftIndexWithin rightIndexWithin same
  obtain ⟨sameTask, sameAttempt⟩ := packed_injective retries leftTask rightTask leftAttempt rightAttempt
    leftAttemptWithin rightAttemptWithin sameGroup
  exact ⟨sameTask, sameAttempt, sameIndex⟩

theorem fresh_blocks_injective (domain : CollisionCounterEncoding.Byte)
    (width retries tasks : Nat) (fits : tasks * retries * width ≤ 256 ^ 15)
    (leftTask rightTask leftAttempt rightAttempt leftIndex rightIndex : Nat)
    (leftTaskWithin : leftTask < tasks) (rightTaskWithin : rightTask < tasks)
    (leftAttemptWithin : leftAttempt < retries) (rightAttemptWithin : rightAttempt < retries)
    (leftIndexWithin : leftIndex < width) (rightIndexWithin : rightIndex < width)
    (same : CollisionCounterEncoding.block domain (freshCounter width retries leftTask leftAttempt leftIndex) =
      CollisionCounterEncoding.block domain (freshCounter width retries rightTask rightAttempt rightIndex)) :
    leftTask = rightTask ∧ leftAttempt = rightAttempt ∧ leftIndex = rightIndex := by
  have leftFits := (fresh_counter_bound width retries tasks leftTask leftAttempt leftIndex
    leftTaskWithin leftAttemptWithin leftIndexWithin).trans_le fits
  have rightFits := (fresh_counter_bound width retries tasks rightTask rightAttempt rightIndex
    rightTaskWithin rightAttemptWithin rightIndexWithin).trans_le fits
  exact fresh_counter_injective width retries leftTask rightTask leftAttempt rightAttempt leftIndex rightIndex
    leftAttemptWithin rightAttemptWithin leftIndexWithin rightIndexWithin
    (CollisionCounterEncoding.block_injective domain _ _ leftFits rightFits same)

theorem fresh_domains_disjoint (leftDomain rightDomain : CollisionCounterEncoding.Byte)
    (different : leftDomain ≠ rightDomain) (leftCounter rightCounter : Nat) :
    CollisionCounterEncoding.block leftDomain leftCounter ≠ CollisionCounterEncoding.block rightDomain rightCounter := by
  intro same
  exact different (List.cons.inj same).1

theorem source_counter_capacity : 1024 * 23 * 65536 ≤ (256 : Nat) ^ 15 := by decide +kernel

theorem retry_at_first_hit (run : Nat → Report Value) (count start offset : Nat) (value : Value)
    (within : offset < count) (hit : (run (start + offset)).outcome = some value)
    (earlier : ∀ previous < offset, (run (start + previous)).outcome = none) :
    (retry run count start).outcome = some value := by
  induction offset generalizing count start with
  | zero =>
      cases count with
      | zero => omega
      | succ count =>
          have actual : (run start).outcome = some value := by simpa using hit
          simp [retry, actual]
  | succ offset ih =>
      cases count with
      | zero => omega
      | succ count =>
          have first : (run start).outcome = none := by simpa using earlier 0 (by omega)
          have later := ih count (start + 1) (by omega)
            (by simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using hit) (by
              intro previous less
              simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using earlier (previous + 1) (by omega))
          simpa [retry, first] using later

/-- Sequential live-resource maximum. This counts logical storage under
release between attempts, not allocator/GC peak resident bytes. -/
def retryPeak (run : Nat → Report Value) (footprint : Nat → Nat) : Nat → Nat → Nat
  | 0, _ => 0
  | count + 1, start =>
      match (run start).outcome with
      | some _ => footprint start
      | none => max (footprint start) (retryPeak run footprint count (start + 1))

theorem retry_peak_bound (run : Nat → Report Value) (footprint : Nat → Nat) (count start cap : Nat)
    (each : ∀ offset < count, footprint (start + offset) ≤ cap) : retryPeak run footprint count start ≤ cap := by
  induction count generalizing start with
  | zero => simp [retryPeak]
  | succ count ih =>
      have first : footprint start ≤ cap := by simpa using each 0 (by omega)
      have later : retryPeak run footprint count (start + 1) ≤ cap := ih (start + 1) (by
        intro offset within
        simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using each (offset + 1) (by omega))
      cases choice : (run start).outcome <;> simp [retryPeak, choice, first, later]

theorem source_bridge_counter_capacity : 65536 * (128 + 10) ≤ (256 : Nat) ^ 15 := by decide +kernel

def sourceAttempt (population : Nat) (forbidden : Finset (Fin population))
    (draw : (Fin population → Fin population) × (Fin population → Fin population)) :
    Report (Fin population × Fin population × Fin population) :=
  let native := CollisionCrossController.batches draw.1 draw.2 Fin.val
    (CollisionSelectionSymmetry.sourceLists population) (CollisionSelectionSymmetry.sourceLists population)
    (CollisionSearchSchedule.budgets 256 9)
  ⟨native.hit.bind (fun triple => if triple.2.2 ∈ forbidden then none else some triple), native.calls⟩

theorem source_attempt_failure_iff (population : Nat) (forbidden : Finset (Fin population))
    (draw : (Fin population → Fin population) × (Fin population → Fin population)) :
    (sourceAttempt population forbidden draw).outcome = none ↔
      draw ∈ CollisionSelectionSymmetry.attemptFailure population
        (CollisionSelectionSymmetry.sourceLists population) (CollisionSelectionSymmetry.sourceLists population)
        (CollisionSearchSchedule.budgets 256 9) forbidden := by
  cases hit : (CollisionCrossController.batches draw.1 draw.2 Fin.val
      (CollisionSelectionSymmetry.sourceLists population) (CollisionSelectionSymmetry.sourceLists population)
      (CollisionSearchSchedule.budgets 256 9)).hit with
  | none => simp [sourceAttempt, CollisionSelectionSymmetry.attemptFailure, CollisionSelectionSymmetry.exhaustedSelection,
      CollisionSelectionSymmetry.rejectedSelection, CollisionSelectionSymmetry.sampledSelect, hit]
  | some triple =>
      rcases triple with ⟨left, right, parent⟩
      simp [sourceAttempt, CollisionSelectionSymmetry.attemptFailure, CollisionSelectionSymmetry.exhaustedSelection,
        CollisionSelectionSymmetry.rejectedSelection, CollisionSelectionSymmetry.sampledSelect, hit]

theorem source_attempt_sound (population : Nat) (forbidden : Finset (Fin population))
    (draw : (Fin population → Fin population) × (Fin population → Fin population))
    (triple : Fin population × Fin population × Fin population)
    (found : (sourceAttempt population forbidden draw).outcome = some triple) :
    draw.1 triple.1 = triple.2.2 ∧ draw.2 triple.2.1 = triple.2.2 ∧ triple.2.2 ∉ forbidden := by
  cases hit : (CollisionCrossController.batches draw.1 draw.2 Fin.val
      (CollisionSelectionSymmetry.sourceLists population) (CollisionSelectionSymmetry.sourceLists population)
      (CollisionSearchSchedule.budgets 256 9)).hit with
  | none => simp [sourceAttempt, hit] at found
  | some earlier =>
      by_cases rejected : earlier.2.2 ∈ forbidden
      · simp [sourceAttempt, hit, rejected] at found
      · have same : earlier = triple := by simpa [sourceAttempt, hit, rejected] using found
        subst earlier
        obtain ⟨count, _, localHit⟩ := CollisionCrossController.batches_origin draw.1 draw.2 Fin.val
          (CollisionSelectionSymmetry.sourceLists population) (CollisionSelectionSymmetry.sourceLists population)
          (CollisionSearchSchedule.budgets 256 9) triple hit
        have correct := CollisionCrossController.search_sound draw.1 draw.2 Fin.val Fin.val_injective
          (CollisionSelectionSymmetry.sourceLists population count) (CollisionSelectionSymmetry.sourceLists population count)
          triple.1 triple.2.1 triple.2.2 localHit
        exact ⟨correct.2.2.1, correct.2.2.2, rejected⟩

theorem source_attempt_work (population : Nat) (sourceSize : population = 65536)
    (forbidden : Finset (Fin population))
    (draw : (Fin population → Fin population) × (Fin population → Fin population)) :
    (sourceAttempt population forbidden draw).calls ≤ 4 * population := by
  have widths : ∀ count ∈ CollisionSearchSchedule.budgets 256 9,
      (CollisionSelectionSymmetry.sourceLists population count).length = count ∧
      (CollisionSelectionSymmetry.sourceLists population count).length = count := by
    intro count member
    obtain ⟨index, within, rfl⟩ := List.mem_map.mp member
    have small : index ≤ 8 := by have := List.mem_range.mp within; omega
    have cap : 256 * 2 ^ index ≤ population := by
      calc
        _ ≤ 256 * 2 ^ 8 := Nat.mul_le_mul_left _ (Nat.pow_le_pow_right (by decide) small)
        _ = _ := by omega
    simp [CollisionSelectionSymmetry.sourceLists, Nat.min_eq_left cap]
  have work := CollisionCrossController.batches_work_bound draw.1 draw.2 Fin.val Fin.val_injective
    (CollisionSelectionSymmetry.sourceLists population) (CollisionSelectionSymmetry.sourceLists population)
    (CollisionSearchSchedule.budgets 256 9) widths
  have cost : ((CollisionSearchSchedule.budgets 256 9).map (2 * ·)).sum =
      CollisionSearchSchedule.completeBatchCap 256 9 := by
    simp [CollisionSearchSchedule.completeBatchCap, CollisionSearchSchedule.budgets, List.map_map,
      Function.comp_def, ← Nat.mul_assoc]
  rw [cost] at work
  exact work.trans (CollisionSearchSchedule.all_batches_within_four_maximum 256 8 population (by omega))

theorem source_retry_work (population : Nat) (sourceSize : population = 65536)
    (forbidden : Finset (Fin population))
    (draws : Nat → (Fin population → Fin population) × (Fin population → Fin population)) (count start : Nat) :
    (retry (fun index => sourceAttempt population forbidden (draws index)) count start).calls ≤ count * (4 * population) :=
  retry_work_bound _ count start (4 * population) (fun offset _ => source_attempt_work population sourceSize forbidden (draws (start + offset)))

def counterDraw (population retries task attempt : Nat)
    (compress : Fin population → List CollisionCounterEncoding.Byte → Fin population)
    (leftState rightState : Fin population) (leftDomain rightDomain : CollisionCounterEncoding.Byte) :
    (Fin population → Fin population) × (Fin population → Fin population) :=
  (fun index => compress leftState (CollisionCounterEncoding.block leftDomain
      (freshCounter population retries task attempt index.val)),
   fun index => compress rightState (CollisionCounterEncoding.block rightDomain
      (freshCounter population retries task attempt index.val)))

/-- Retain the attempt number so a returned pair of indices identifies the
actual counter blocks instead of accidentally reconstructing attempt zero. -/
def scopedRun (population retries task : Nat)
    (compress : Fin population → List CollisionCounterEncoding.Byte → Fin population)
    (leftState rightState : Fin population) (leftDomain rightDomain : CollisionCounterEncoding.Byte)
    (forbidden : Finset (Fin population)) (attempt : Nat) :
    Report (Nat × (Fin population × Fin population × Fin population)) :=
  let result := sourceAttempt population forbidden
    (counterDraw population retries task attempt compress leftState rightState leftDomain rightDomain)
  ⟨result.outcome.map (fun triple => (attempt, triple)), result.calls⟩

theorem scoped_retry_work (population : Nat) (sourceSize : population = 65536) (retries task : Nat)
    (compress : Fin population → List CollisionCounterEncoding.Byte → Fin population)
    (leftState rightState : Fin population) (leftDomain rightDomain : CollisionCounterEncoding.Byte)
    (forbidden : Finset (Fin population)) :
    (retry (scopedRun population retries task compress leftState rightState leftDomain rightDomain forbidden) retries 0).calls ≤
      retries * (4 * population) := by
  apply retry_work_bound
  intro offset _
  exact source_attempt_work population sourceSize forbidden _

theorem scoped_retry_sound (population retries task : Nat)
    (compress : Fin population → List CollisionCounterEncoding.Byte → Fin population)
    (leftState rightState : Fin population) (leftDomain rightDomain : CollisionCounterEncoding.Byte)
    (forbidden : Finset (Fin population))
    (saved : Nat × (Fin population × Fin population × Fin population))
    (found : (retry (scopedRun population retries task compress leftState rightState leftDomain rightDomain forbidden)
      retries 0).outcome = some saved) :
    saved.1 < retries ∧
      compress leftState (CollisionCounterEncoding.block leftDomain
        (freshCounter population retries task saved.1 saved.2.1.val)) = saved.2.2.2 ∧
      compress rightState (CollisionCounterEncoding.block rightDomain
        (freshCounter population retries task saved.1 saved.2.2.1.val)) = saved.2.2.2 ∧ saved.2.2.2 ∉ forbidden := by
  obtain ⟨attempt, within, localHit⟩ := retry_origin
    (scopedRun population retries task compress leftState rightState leftDomain rightDomain forbidden) retries 0 saved found
  simp only [Nat.zero_add] at localHit
  cases hit : (sourceAttempt population forbidden
      (counterDraw population retries task attempt compress leftState rightState leftDomain rightDomain)).outcome with
  | none => simp [scopedRun, hit] at localHit
  | some triple =>
      have same : (attempt, triple) = saved := by simpa [scopedRun, hit] using localHit
      subst saved
      have correct := source_attempt_sound population forbidden
        (counterDraw population retries task attempt compress leftState rightState leftDomain rightDomain) triple hit
      exact ⟨within, correct⟩

theorem distinct_attempt_blocks (domain : CollisionCounterEncoding.Byte)
    (width retries tasks : Nat) (fits : tasks * retries * width ≤ 256 ^ 15)
    (task : Nat) (taskWithin : task < tasks) (leftAttempt rightAttempt leftIndex rightIndex : Nat)
    (leftAttemptWithin : leftAttempt < retries) (rightAttemptWithin : rightAttempt < retries)
    (leftIndexWithin : leftIndex < width) (rightIndexWithin : rightIndex < width)
    (different : leftAttempt ≠ rightAttempt) :
    CollisionCounterEncoding.block domain (freshCounter width retries task leftAttempt leftIndex) ≠
      CollisionCounterEncoding.block domain (freshCounter width retries task rightAttempt rightIndex) := by
  intro same
  exact different (fresh_blocks_injective domain width retries tasks fits task task leftAttempt rightAttempt leftIndex rightIndex
    taskWithin taskWithin leftAttemptWithin rightAttemptWithin leftIndexWithin rightIndexWithin same).2.1

end Cryptopals.CollisionReliabilityController
