import CheckReturnBuffers

/-! The caller can retain all twelve groups throughout a subroutine.
    A return may replace a single group without changing the others.
    A partial list snapshot fits throughout an arithmetic evaluation. -/

set_option autoImplicit false

namespace Cryptopals.ReturnCaller

open LiveBank LiveWhole LiveTrace ReturnFrame ReturnBuffers ReturnExecution
open PaddingSourceController PaddingOracleSourceTrace

variable {n b d v bits len : ℕ} {j : Job n}
variable {st : State} {seq : List Step} {f : ℤ → Bool}
variable {rows : Slot → List ℤ} {snap : IntervalStorage.Snapshot}

deriving instance DecidableEq for Slot

def write (rows : Slot → List ℤ) (i : Slot) (xs : List ℤ) : Slot → List ℤ :=
  fun k => if i = k then xs else rows k

theorem write_here (i : Slot) (xs : List ℤ) : write rows i xs i = xs := by simp [write]

theorem write_else {i k : Slot} (different : i ≠ k) (xs : List ℤ) :
    write rows i xs k = rows k := by simp [write,different]

/-- Sources are semantic operations. A callback reads an existing
    caller field. No capacity or pre-encoded image is a premise. -/
inductive Held (f : ℤ → Bool) (n b d bits len : ℕ) (st : State) (seq : List Step) :
    (Slot → List ℤ) → Prop
  | start : Held f n b d bits len st seq (fun _ => [])
  | caller {rows : Slot → List ℤ} {xs : List ℤ}
      (prev : Held f n b d bits len st seq rows) (i : Slot)
      (ev : Outer n b d bits len xs) :
      Held f n b d bits len st seq (write rows i xs)
  | localStep {rows : Slot → List ℤ} {xs : List ℤ}
      (prev : Held f n b d bits len st seq rows) (i : Slot)
      (ev : Local f n b d st seq xs) :
      Held f n b d bits len st seq (write rows i xs)
  | callback {rows : Slot → List ℤ} {s : ℤ} {x e : ℕ}
      (prev : Held f n b d bits len st seq rows) (i : Slot)
      (src : Origin f n b d bits len st seq (rows i))
      (field : s ∈ rows i) (input : x < n) (exp : e < 2^bits) (reply : Bool) :
      Held f n b d bits len st seq (write rows .callback (LiveBoundary.call n e x s reply))

theorem held_sources (held : Held f n b d bits len st seq rows) :
    ∀ i, Around f n b d bits len st seq (rows i) := by
  induction held with
  | start => exact fun _ => .inl (.inr .empty)
  | caller _ i ev ih =>
    intro k
    by_cases h : i = k
    · subst k
      rw [write_here]
      exact .inl (.inl ev)
    · rw [write_else h]
      exact ih _
  | localStep _ i ev ih =>
    intro k
    by_cases h : i = k
    · subst k
      rw [write_here]
      exact .inl (.inr ev)
    · rw [write_else h]
      exact ih _
  | callback _ i src field input exp reply ih =>
    intro k
    by_cases h : Slot.callback = k
    · subst k
      rw [write_here]
      exact .inr ⟨_,_,_,_,_,src,field,input,exp,rfl⟩
    · rw [write_else h]
      exact ih _

/-- An empty output buffer for entry, or a finished one on exit.
    This covers returns that never invoked an arithmetic routine. -/
def quiet (len : ℕ) (snap : IntervalStorage.Snapshot) (pc : Fin 128)
    (rows : Slot → List ℤ) (value : ℕ) : Machine :=
  ⟨idle snap len value,⟨pc.val,by omega⟩,layout.map rows⟩

def Fits (d v bits len : ℕ) (m : Machine) :=
  LiveBank.Valid d v bits len m ∧ encode d v bits len m < 2^space d v bits len

theorem idle_at (cover : CoveredAt f n b d v bits len st seq)
    (held : Held f n b d bits len st seq rows)
    (part : Partial (picture n b st seq) snap) (pc : Fin 128) (value : ℕ) :
    InUse f n b d v bits len st seq (quiet len (picture n b st seq) pc rows value) ∧
    Fits d v bits len (quiet len snap pc rows value) := by
  have membership : InUse f n b d v bits len st seq
      (quiet len (picture n b st seq) pc rows value) :=
    .load _ _ (.inr ⟨value,rfl⟩) (held_sources held)
  have old := (cover _ membership).1
  have valid := partial_valid old.payload.inner.lists part
  have full : LiveBank.Valid d v bits len (quiet len snap pc rows value) :=
    ⟨idle_ready valid value,old.count,old.locals⟩
  exact ⟨membership,full,machine_fits full⟩

def DuringCall (f : ℤ → Bool) (n b d v bits len : ℕ) (st : State) (seq : List Step)
    (pc : Fin 128) (rows : Slot → List ℤ) (snap : IntervalStorage.Snapshot) (j : Job n) :=
  SafeRun f n b d v bits len st seq pc rows j ∧
  ∀ a, Path (Move n) (first j len) a →
    let m := save len snap pc rows a
    Fits d v bits len m ∧ restore m = a ∧ m.tag.val%128 = pc.val ∧
    m.payload.inner.lists = snap ∧ m.rows = layout.map rows ∧
    Path (Move n) (restore m) (last j len)

theorem call_at (h : Size n b d v bits len) (ad : Admitted d v bits len j)
    (cover : CoveredAt f n b d v bits len st seq)
    (held : Held f n b d bits len st seq rows)
    (part : Partial (picture n b st seq) snap) (pc : Fin 128) :
    DuringCall f n b d v bits len st seq pc rows snap j := by
  have run := safe_run h ad cover pc rows (held_sources held)
  have old := (idle_at cover held part pc 0).2.1
  have current : IntervalStorage.Valid d snap := old.payload.inner.lists
  refine ⟨run,?_⟩
  intro a path
  have valid : LiveBank.Valid d v bits len (save len snap pc rows a) :=
    ⟨saved_ready h ad (reached ad path) current,old.count,old.locals⟩
  obtain ⟨same,addr,lists,locals⟩ := recover len snap pc rows a
  refine ⟨⟨valid,machine_fits valid⟩,same,addr,lists,locals,?_⟩
  rw [same]
  exact (run.2 a path).2.1

/-- A finished buffer can be committed after return. Replacing the
    designated destination preserves every other caller value. -/
theorem commit_result (h : Size n b d v bits len) (ad : Admitted d v bits len j)
    (cover : CoveredAt f n b d v bits len st seq)
    (held : Held f n b d bits len st seq rows)
    (part : Partial (picture n b st seq) snap) (pc : Fin 128)
    (dest : Slot) {xs : List ℤ} (ev : Origin f n b d bits len st seq xs) :
    let current := save len snap pc rows (last j len)
    let after := quiet len snap pc (write rows dest xs) j.word
    DuringCall f n b d v bits len st seq pc rows snap j ∧
    Fits d v bits len current ∧ Fits d v bits len after ∧
    current.payload.output = after.payload.output ∧
    current.payload.inner.lists = after.payload.inner.lists ∧
    write rows dest xs dest = xs ∧ ∀ k, dest ≠ k → write rows dest xs k = rows k := by
  have run := call_at h ad cover held part pc
  have done := (run.2 _ run.1.1).1
  have next : Held f n b d bits len st seq (write rows dest xs) := by
    rcases ev with outer|inside
    · exact .caller held dest outer
    · exact .localStep held dest inside
  refine ⟨run,done,(idle_at cover next part pc j.word).2,?_,rfl,write_here _ _,
    fun _ different => write_else different _⟩
  change RSAEntry.fixedBytes len j.word ++ [] = RSAEntry.fixedBytes len j.word
  exact List.append_nil _

def BoundAt (f : ℤ → Bool) (n b d v bits len : ℕ) (st : State) (seq : List Step) :=
  ∀ rows, Held f n b d bits len st seq rows →
  ∀ snap, Partial (picture n b st seq) snap → ∀ pc : Fin 128,
    (∀ value, Fits d v bits len (quiet len snap pc rows value)) ∧
    ∀ j : Job n, Admitted d v bits len j → DuringCall f n b d v bits len st seq pc rows snap j

theorem bound_at (h : Size n b d v bits len) (cover : CoveredAt f n b d v bits len st seq) :
    BoundAt f n b d v bits len st seq :=
  fun _ held _ part pc =>
    ⟨fun value => (idle_at cover held part pc value).2,
      fun _ ad => call_at h ad cover held part pc⟩

#print axioms write_here
#print axioms write_else
#print axioms held_sources
#print axioms idle_at
#print axioms call_at
#print axioms commit_result
#print axioms bound_at

end Cryptopals.ReturnCaller
