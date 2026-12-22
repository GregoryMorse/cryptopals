import CheckHostTotals
import CheckHostOrdering
import CheckHostRounding

/-! Sort and merge correspondence at every committed update. The
    forward input prefixes differ from the suffixes consumed by the
    mathematical sort. They obey the same four-buffer allowance. -/

set_option autoImplicit false

namespace Cryptopals.HostLists

open HostOrdering HostAdmission HostTotals
open PaddingIntervals PaddingOracleHostMerge PaddingOracleHostRefine
open PaddingOracleSourceTrace PaddingSourceController PaddingRefinementWork47
open IntervalStorage LiveTrace LiveRefinement ReturnBuffers LiveBank
open ReturnSites ReturnCaller LiveWhole

variable {xs ys : List Interval} {a : Interval} {s t : Snapshot}
variable {n b d v bits len initial budget quota e x : ℕ} {f : ℤ → Bool}
variable {st now final : State} {steps tail : List Step}

/-- Intermediate insertion positions in the host, including the
    initial position and the position after the last decrement. -/
theorem insertion_room (full : Buffer d xs) (i : ℕ) (next : xs[i]? = some a) :
    let prior := (xs.take i).foldl place []
    cursor a prior.reverse ≤ prior.length ∧ prior.length = i ∧
    ∀ j ≤ prior.length, Buffer d (insertion a prior j) ∧
      signed j = (j : ℤ) ∧ (0 < j → signed (j-1) = (j : ℤ)-1) := by
  obtain ⟨le,eq⟩ := List.getElem?_eq_some_iff.mp next
  have count := full.2.1
  have size : ((xs.take i).foldl place []).length = i := by
    rw [manual_sort,sortIntervals_length,List.length_take,min_eq_left le.le]
  have first := (cursor_correct a ((xs.take i).foldl place []).reverse).1
  rw [List.length_reverse] at first
  refine ⟨first,size,?_⟩
  intro j hj
  refine ⟨buffer_partial full ?_ ?_,cast_exact (by omega),?_⟩
  · intro p hp
    rcases (insertion_member _ _ _ _).mp hp with rfl|inside
    · rw [← eq]
      exact List.getElem_mem _
    · rw [manual_sort] at inside
      exact List.mem_of_mem_take ((sortIntervals_mem _ _).mp inside)
  · rw [insertion_length,size]
    omega
  · intro pos
    rw [cast_exact (by omega)]
    omega

inductive Forward (s : Snapshot) : Snapshot → Prop
  | sorted (k : ℕ) :
      Forward s (working s s.raw ((s.raw.take k).foldl place []) [])
  | inserted {k : ℕ} {a : Interval} (next : s.raw[k]? = some a)
      (j : ℕ) (room : j ≤ k) :
      Forward s (working s s.raw (insertion a ((s.raw.take k).foldl place []) j) [])
  | merging (k : ℕ) :
      Forward s (working s s.raw s.sorted ((s.sorted.take k).foldl appendOrExtend []))

theorem forward_valid (full : IntervalStorage.Valid d s) (part : Forward s t) :
    IntervalStorage.Valid d t := by
  cases part with
  | sorted k =>
    rw [manual_sort]
    refine working_valid full full.raw (buffer_partial full.raw ?_ ?_) (by simp [Digits]) (by simp)
    · intro p hp
      exact List.mem_of_mem_take ((sortIntervals_mem _ _).mp hp)
    · simp [sortIntervals_length]
  | inserted next j room =>
    obtain ⟨_,eq,all⟩ := insertion_room full.raw _ next
    exact working_valid full full.raw (all j (eq.symm ▸ room)).1 (by simp [Digits]) (by simp)
  | merging k =>
    have eq : (s.sorted.take k).foldl appendOrExtend [] = (merged s.sorted k).reverse :=
      merge_fold _ []
    rw [eq]
    exact partial_valid full (.reverse k)

theorem forward_machine {rows : Slot → List ℤ}
    (site : AtSite f n b d v bits len st steps)
    (held : Held f n b d bits len st steps rows)
    (part : Forward (picture n b st steps) t) (pc : Fin 128) (value : ℕ) :
    ReturnCaller.Fits d v bits len (quiet len t pc rows value) := by
  have membership : InUse f n b d v bits len st steps
      (quiet len (picture n b st steps) pc rows value) :=
    .load _ _ (.inr ⟨value,rfl⟩) (held_sources held)
  have old := (site.1 _ membership).1
  have valid := forward_valid old.payload.inner.lists part
  have ready : LiveBank.Valid d v bits len (quiet len t pc rows value) :=
    ⟨idle_ready valid value,old.count,old.locals⟩
  exact ⟨ready,machine_fits ready⟩

theorem suffix_execution {ok : ℤ → Prop}
    (exec : SourceExecution ok n b final st steps) (here : At st steps now tail) :
    SourceExecution ok n b final now tail := by
  induction here with
  | here => exact exec
  | later _ ih =>
    rw [SourceExecution] at exec
    exact ih exec.2.2.2.2.2.2.2

def Lists (n b d : ℕ) (now : State) (a : Step) : Prop :=
  let raw := rawRefine now.intervals a.multiplier n b
  Buffer d raw ∧ (∀ p ∈ raw, p.1 ≤ p.2) ∧
  (raw.foldl place []).foldl appendOrExtend [] = a.after ∧
  (∀ sorted : List Interval, sorted.Pairwise beforeEq → sorted.Perm raw →
    sorted.foldl appendOrExtend [] = a.after) ∧
  (∀ t, Forward (picture n b now [a]) t → IntervalStorage.Valid d t)

theorem lists {a : Step}
    (route : Route f n e x b initial budget d v steps)
    (here : At (initialState b initial) steps now (a::tail)) : Lists n b d now a := by
  have suffix := suffix_execution route.1 here
  rw [SourceExecution] at suffix
  have answer := suffix.2.2.2.2.2.1
  have image := (route.2.2.2.2.2.2 now _ here).1
  have raw : Buffer d (rawRefine now.intervals a.multiplier n b) := image.raw
  refine ⟨raw,fun p hp => (raw.1 p hp).2.1,?_,?_,fun _ part => forward_valid image part⟩
  · exact (manual_merge _).trans answer.symm
  · intro sorted order perm
    exact (reference_merge order perm).trans answer.symm

/-- All visits, including the suffix at the final state. The list
    correspondence is required precisely where there is another step. -/
theorem joined (h : Size n b d v bits len)
    (route : Route f n e x b initial budget d v steps)
    (bound : initial+budget ≤ quota) (cap : quota ≤ 2000000) :
    Accounting f n e x b initial budget d quota steps ∧
    ∀ now a tail, At (initialState b initial) steps now (a::tail) → Lists n b d now a :=
  ⟨accounting h route bound cap,fun _ _ _ here => lists route here⟩

#print axioms insertion_room
#print axioms forward_valid
#print axioms forward_machine
#print axioms suffix_execution
#print axioms lists
#print axioms joined

end Cryptopals.HostLists
