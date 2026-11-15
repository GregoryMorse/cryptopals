import CollisionReliabilityController
import CollisionDiamondMerge

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionDynamicDiamond

open CollisionJouxController

variable {State Payload : Type} [DecidableEq State]

/-- Newest-first manual cache. Cached values are source/block pairs, not
an assumed collision-finding oracle. -/
def lookup (key : State) : List (State × Payload) → Option Payload
  | [] => none
  | (saved, value) :: rest => if key = saved then some value else lookup key rest

theorem lookup_sound (key : State) (entries : List (State × Payload)) (value : Payload)
    (found : lookup key entries = some value) : (key, value) ∈ entries := by
  induction entries with
  | nil => cases found
  | cons entry rest ih =>
      rcases entry with ⟨saved, output⟩
      by_cases same : key = saved
      · simp only [lookup, ite_eq_left same, Option.some.injEq] at found
        subst saved
        subst output
        exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ih (by simpa only [lookup, ite_eq_right same] using found))

theorem lookup_complete (key : State) (entries : List (State × Payload))
    (present : key ∈ entries.map Prod.fst) : ∃ value, lookup key entries = some value := by
  induction entries with
  | nil => cases present
  | cons entry rest ih =>
      rcases entry with ⟨saved, output⟩
      by_cases same : key = saved
      · exact ⟨output, by simp only [lookup, ite_eq_left same]⟩
      · obtain ⟨value, found⟩ := ih (by simpa only [List.map_cons, List.mem_cons, same, false_or] using present)
        exact ⟨value, by simpa only [lookup, ite_eq_right same] using found⟩

abbrev Edge (State : Type) := State × (Block × State)

structure Work (State : Type) where
  active : List State
  parents : List State
  edges : List (Edge State)
  cache : List (State × (State × Block))
  calls : Nat

def start (current : List State) : Work State := ⟨current, [], [], [], 0⟩

def remember (child : State) (block : Block) (output : State) (work : Work State) : Work State :=
  { work with cache := (output, child, block) :: work.cache, calls := work.calls + 1 }

def join (child other : State) (block previous : Block) (output : State) (work : Work State) : Work State :=
  ⟨(work.active.erase child).erase other, output :: work.parents,
    (child, block, output) :: (other, previous, output) :: work.edges, work.cache, work.calls + 1⟩

/-- Probe only an active line. A new hit can join two distinct active
lines only at a previously unused parent. Stale/same-line hits are replaced. -/
def step (compress : State → Block → State) (child : State) (block : Block) (work : Work State) : Work State :=
  if child ∈ work.active then
    let output := compress child block
    if output ∈ work.parents then { work with calls := work.calls + 1 }
    else
      match lookup output work.cache with
      | none => remember child block output work
      | some (other, previous) =>
          if other = child ∨ other ∉ work.active then remember child block output work
          else join child other block previous output work
  else work

structure Valid (compress : State → Block → State) (original : List State) (work : Work State) : Prop where
  parentsUnique : work.parents.Nodup
  partition : original.Perm (work.active ++ work.edges.map Prod.fst)
  arity : work.edges.length = 2 * work.parents.length
  edgesSound : ∀ edge ∈ work.edges,
    compress edge.1 edge.2.1 = edge.2.2 ∧ edge.2.1.length = 16 ∧ edge.2.2 ∈ work.parents
  cacheSound : ∀ entry ∈ work.cache,
    compress entry.2.1 entry.2.2 = entry.1 ∧ entry.2.2.length = 16
  cacheBudget : work.cache.length ≤ work.calls

omit [DecidableEq State] in
theorem start_valid (compress : State → Block → State) (current : List State) : Valid compress current (start current) := by
  constructor <;> simp [start]

omit [DecidableEq State] in
theorem remember_valid (compress : State → Block → State) (original : List State) (work : Work State)
    (valid : Valid compress original work) (child : State) (block : Block) (output : State)
    (correct : compress child block = output) (width : block.length = 16) :
    Valid compress original (remember child block output work) := by
  refine ⟨valid.parentsUnique, valid.partition, valid.arity, valid.edgesSound, ?_, ?_⟩
  · intro entry member
    rcases List.mem_cons.mp member with rfl | previous
    · exact ⟨correct, width⟩
    · exact valid.cacheSound entry previous
  · exact Nat.succ_le_succ valid.cacheBudget

theorem remove_two_permutation (current : List State) (child other : State)
    (first : child ∈ current) (second : other ∈ current) (different : child ≠ other) :
    current.Perm (((current.erase child).erase other) ++ [child, other]) := by
  have otherRemains : other ∈ current.erase child := (List.mem_erase_of_ne different.symm).mpr second
  have firstPermutation := List.perm_cons_erase first
  have secondPermutation := List.perm_cons_erase otherRemains
  have heads : current.Perm ([child, other] ++ (current.erase child).erase other) :=
    firstPermutation.trans (secondPermutation.cons child)
  exact heads.trans List.perm_append_comm

theorem join_valid (compress : State → Block → State) (original : List State) (work : Work State)
    (valid : Valid compress original work) (child other : State) (block previous : Block) (output : State)
    (first : child ∈ work.active) (second : other ∈ work.active) (different : child ≠ other)
    (fresh : output ∉ work.parents) (correct : compress child block = output) (width : block.length = 16)
    (otherCorrect : compress other previous = output) (otherWidth : previous.length = 16) :
    Valid compress original (join child other block previous output work) := by
  constructor
  · exact List.nodup_cons.mpr ⟨fresh, valid.parentsUnique⟩
  · have moved := (remove_two_permutation work.active child other first second different).append_right (work.edges.map Prod.fst)
    simpa only [join, List.map_cons, List.append_assoc, List.cons_append, List.nil_append] using valid.partition.trans moved
  · simp only [join, List.length_cons]
    have count := valid.arity
    omega
  · intro edge member
    rcases List.mem_cons.mp member with rfl | later
    · exact ⟨correct, width, List.mem_cons_self⟩
    · rcases List.mem_cons.mp later with rfl | old
      · exact ⟨otherCorrect, otherWidth, List.mem_cons_self⟩
      · have data := valid.edgesSound edge old
        exact ⟨data.1, data.2.1, List.mem_cons_of_mem _ data.2.2⟩
  · exact valid.cacheSound
  · dsimp only [join]
    exact valid.cacheBudget.trans (Nat.le_succ _)

theorem step_valid (compress : State → Block → State) (original : List State) (work : Work State)
    (valid : Valid compress original work) (child : State) (block : Block) (width : block.length = 16) :
    Valid compress original (step compress child block work) := by
  by_cases live : child ∈ work.active
  · by_cases used : compress child block ∈ work.parents
    · simp only [step, ite_eq_left live, ite_eq_left used]
      exact ⟨valid.parentsUnique, valid.partition, valid.arity, valid.edgesSound, valid.cacheSound,
        valid.cacheBudget.trans (Nat.le_succ _)⟩
    · cases found : lookup (compress child block) work.cache with
      | none =>
          simpa only [step, ite_eq_left live, ite_eq_right used, found] using
            remember_valid compress original work valid child block _ rfl width
      | some pair =>
          rcases pair with ⟨other, previous⟩
          by_cases unusable : other = child ∨ other ∉ work.active
          · simpa only [step, ite_eq_left live, ite_eq_right used, found, ite_eq_left unusable] using
              remember_valid compress original work valid child block _ rfl width
          · have otherLive : other ∈ work.active := by by_contra absent; exact unusable (Or.inr absent)
            have distinct : child ≠ other := fun same => unusable (Or.inl same.symm)
            have cached := valid.cacheSound _ (lookup_sound _ _ _ found)
            simpa only [step, ite_eq_left live, ite_eq_right used, found, ite_eq_right unusable] using
              join_valid compress original work valid child other block previous _ live otherLive distinct used rfl width cached.1 cached.2
  · simpa only [step, ite_eq_right live] using valid

theorem step_calls (compress : State → Block → State) (child : State) (block : Block) (work : Work State) :
    (step compress child block work).calls ≤ work.calls + 1 := by
  unfold step
  split
  · dsimp only
    split
    · exact le_refl _
    · split
      · exact le_refl _
      · split <;> exact le_refl _
  · exact Nat.le_succ _

theorem inactive_step (compress : State → Block → State) (child : State) (block : Block) (work : Work State)
    (inactive : child ∉ work.active) : step compress child block work = work := by
  simp only [step, ite_eq_right inactive]

theorem step_active_subset (compress : State → Block → State) (child : State) (block : Block) (work : Work State) :
    (step compress child block work).active ⊆ work.active := by
  unfold step
  split
  · dsimp only
    split
    · exact fun _ member => member
    · split
      · exact fun _ member => member
      · split
        · exact fun _ member => member
        · exact fun _ member => List.mem_of_mem_erase (List.mem_of_mem_erase member)
  · exact fun _ member => member

def drive (compress : State → Block → State) : List (State × Block) → Work State → Work State
  | [], work => work
  | (child, block) :: rest, work => drive compress rest (step compress child block work)

theorem drive_valid (compress : State → Block → State) (original : List State) (work : Work State)
    (valid : Valid compress original work) (queries : List (State × Block))
    (widths : ∀ query ∈ queries, query.2.length = 16) : Valid compress original (drive compress queries work) := by
  induction queries generalizing work with
  | nil => exact valid
  | cons query rest ih =>
      exact ih _ (step_valid compress original work valid query.1 query.2 (widths query (by simp)))
        (fun value member => widths value (List.mem_cons_of_mem _ member))

theorem drive_calls (compress : State → Block → State) (queries : List (State × Block)) (work : Work State) :
    (drive compress queries work).calls ≤ work.calls + queries.length := by
  induction queries generalizing work with
  | nil => exact le_refl _
  | cons query rest ih =>
      have following := ih (step compress query.1 query.2 work)
      have current := step_calls compress query.1 query.2 work
      simp only [drive, List.length_cons]
      omega

theorem drive_active_subset (compress : State → Block → State) (queries : List (State × Block)) (work : Work State) :
    (drive compress queries work).active ⊆ work.active := by
  induction queries generalizing work with
  | nil => exact fun _ member => member
  | cons query rest ih =>
      intro child member
      exact step_active_subset compress query.1 query.2 work ((ih (step compress query.1 query.2 work)) member)

theorem no_reactivation (compress : State → Block → State) (queries : List (State × Block)) (work : Work State)
    (child : State) (absent : child ∉ work.active) : child ∉ (drive compress queries work).active := by
  intro member
  exact absent (drive_active_subset compress queries work member)

omit [DecidableEq State] in
theorem conserved_count (compress : State → Block → State) (original : List State) (work : Work State)
    (valid : Valid compress original work) : work.active.length + 2 * work.parents.length = original.length := by
  have count := valid.partition.length_eq
  have edges := valid.arity
  simp only [List.length_append, List.length_map] at count
  omega

omit [DecidableEq State] in
theorem active_unique (compress : State → Block → State) (original : List State) (work : Work State)
    (valid : Valid compress original work) (unique : original.Nodup) : work.active.Nodup := by
  have partitionUnique := valid.partition.nodup_iff.mp unique
  exact (List.nodup_append.mp partitionUnique).1

omit [DecidableEq State] in
theorem edge_keys_unique (compress : State → Block → State) (original : List State) (work : Work State)
    (valid : Valid compress original work) (unique : original.Nodup) : (work.edges.map Prod.fst).Nodup := by
  have partitionUnique := valid.partition.nodup_iff.mp unique
  exact (List.nodup_append.mp partitionUnique).2.1

omit [DecidableEq State] in
theorem logical_storage (compress : State → Block → State) (original : List State) (work : Work State)
    (valid : Valid compress original work) :
    work.active.length + work.parents.length + work.edges.length + work.cache.length ≤ 2 * original.length + work.calls := by
  have conserved := conserved_count compress original work valid
  have edges := valid.arity
  have cache := valid.cacheBudget
  omega

def queries (population stride task rounds : Nat) (current : List State) : List (State × Block) :=
  (List.range rounds).flatMap fun round => List.ofFn fun index : Fin current.length =>
    (current[index.val], CollisionCounterEncoding.block 192
      (CollisionReliabilityController.freshCounter population stride task round index.val))

omit [DecidableEq State] in
theorem query_origin (population stride task rounds : Nat) (current : List State)
    (query : State × Block) (member : query ∈ queries population stride task rounds current) :
    ∃ round < rounds, ∃ index : Fin current.length, query =
      (current[index.val], CollisionCounterEncoding.block 192
        (CollisionReliabilityController.freshCounter population stride task round index.val)) := by
  obtain ⟨round, inRange, belongs⟩ := List.mem_flatMap.mp member
  obtain ⟨index, same⟩ := List.mem_ofFn.mp belongs
  exact ⟨round, List.mem_range.mp inRange, index, same.symm⟩

omit [DecidableEq State] in
theorem query_count (population stride task rounds : Nat) (current : List State) :
    (queries population stride task rounds current).length = rounds * current.length := by
  induction rounds with
  | zero => simp [queries]
  | succ rounds ih =>
      simp only [queries, List.range_succ, List.flatMap_append, List.flatMap_cons, List.flatMap_nil,
        List.append_nil, List.length_append, List.length_ofFn]
      change (queries population stride task rounds current).length + current.length = _
      rw [ih, Nat.succ_mul]

omit [DecidableEq State] in
theorem query_width (population stride task rounds : Nat) (current : List State)
    (query : State × Block) (member : query ∈ queries population stride task rounds current) : query.2.length = 16 := by
  obtain ⟨round, _, index, rfl⟩ := query_origin population stride task rounds current query member
  exact CollisionCounterEncoding.block_width _ _

omit [DecidableEq State] in
theorem query_source (population stride task rounds : Nat) (current : List State)
    (query : State × Block) (member : query ∈ queries population stride task rounds current) : query.1 ∈ current := by
  obtain ⟨round, _, index, rfl⟩ := query_origin population stride task rounds current query member
  exact List.getElem_mem _

omit [DecidableEq State] in
theorem query_field (population stride task rounds : Nat) (current : List State)
    (linesFit : current.length ≤ population) (roundsFit : rounds ≤ stride)
    (capacity : (task + 1) * stride * population ≤ 256 ^ 15)
    (query : State × Block) (member : query ∈ queries population stride task rounds current) :
    ∃ counter < 256 ^ 15, query.2 = CollisionCounterEncoding.block 192 counter := by
  obtain ⟨round, within, index, rfl⟩ := query_origin population stride task rounds current query member
  refine ⟨_, ?_, rfl⟩
  exact (CollisionReliabilityController.fresh_counter_bound population stride (task + 1) task round index.val
    (by omega) (by omega) (by omega)).trans_le capacity

def level (compress : State → Block → State) (population stride task rounds : Nat) (current : List State) : Work State :=
  drive compress (queries population stride task rounds current) (start current)

theorem level_valid (compress : State → Block → State) (population stride task rounds : Nat) (current : List State) :
    Valid compress current (level compress population stride task rounds current) :=
  drive_valid compress current (start current) (start_valid compress current) _ (query_width population stride task rounds current)

theorem level_work (compress : State → Block → State) (population stride task rounds : Nat) (current : List State) :
    (level compress population stride task rounds current).calls ≤ rounds * current.length := by
  simpa only [level, start, Nat.zero_add, query_count] using
    drive_calls compress (queries population stride task rounds current) (start current)

end Cryptopals.CollisionDynamicDiamond
