import CheckReturnWire
import CheckLiveWhole

/-!
Run the register transitions from an explicit initial state, retain all
caller data across an interruption, and resume to the unique answer.
Only the phase bit is needed in addition to the caller's control index.
-/

set_option autoImplicit false

namespace Cryptopals.ReturnExecution

open ReturnFrame ReturnPop ReturnWire ReturnRead LiveBank LiveWhole IntegerWorkspace
open PaddingSourceController PaddingOracleSourceTrace LiveTrace

variable {n b d v bits len : ℕ} {j : Job n}
variable {st : State} {seq : List Step} {f : ℤ → Bool}

inductive Phase
  | descending (p : Frame)
  | returning (r : Result)

def first (j : Job n) (len : ℕ) := Phase.descending (start j len)
def last (j : Job n) (len : ℕ) := Phase.returning (answer j len)

inductive Move (n : ℕ) : Phase → Phase → Prop
  | down {p q : Frame} (step : Down p q) : Move n (.descending p) (.descending q)
  | turn {p : Frame} (leaf : Leaf p) :
      Move n (.descending p) (.returning (beginReturn n p))
  | up {r s : Result} (step : Up n r s) : Move n (.returning r) (.returning s)

def Active (j : Job n) (len : ℕ) : Phase → Prop
  | .descending p => Tracked j len p
  | .returning r => Returning j len r

variable {a c : Phase}

theorem preserved (ad : Admitted d v bits len j) (here : Active j len a)
    (step : Move n a c) : Active j len c := by
  cases step with
  | down step => exact tracked_down here step
  | turn leaf => exact leaf_return ad here leaf
  | up step => exact returning_up ad here step

theorem reached (ad : Admitted d v bits len j) (path : Path (Move n) (first j len) a) :
    Active j len a :=
  path_preserves (P := Active j len) (preserved ad) path (start_tracked j len)

def rank : Phase → ℕ × ℕ
  | .descending p => (height p+1,0)
  | .returning r => (0,count r)

theorem falls (ad : Admitted d v bits len j) (here : Active j len a)
    (step : Move n a c) :
    (rank c).1 < (rank a).1 ∨ (rank c).1 = (rank a).1 ∧ (rank c).2 < (rank a).2 := by
  cases step with
  | down step => exact .inl (Nat.succ_lt_succ (ReturnFrame.decreasing ad here step))
  | turn _ => exact .inl (Nat.zero_lt_succ _)
  | up step => exact .inr ⟨rfl,Nat.lt_of_succ_le (consumed step).le⟩

theorem progress (ad : Admitted d v bits len j) (here : Active j len a) :
    a = last j len ∨ ∃ c, Move n a c := by
  cases a with
  | descending p =>
    rcases down_progress p with leaf|⟨q,step⟩
    · exact .inr ⟨_,.turn leaf⟩
    · exact .inr ⟨_,.down step⟩
  | returning r =>
    rcases up_progress n r with done|⟨u,step⟩
    · exact .inl (congrArg Phase.returning (exact_result ad here done))
    · exact .inr ⟨_,.up step⟩

theorem no_move (j : Job n) (len : ℕ) (c : Phase) : ¬Move n (last j len) c := by
  intro step
  cases step with
  | up step => cases step <;> simp [answer] at *

theorem resume (ad : Admitted d v bits len j) {a : Phase} (here : Active j len a) :
    Path (Move n) a (last j len) := by
  rcases progress ad here with eq|⟨c,step⟩
  · rw [eq]
    exact .here _
  · exact .step step (resume ad (preserved ad here step))
termination_by ((rank a).1,(rank a).2)
decreasing_by
  rcases falls ad here step with less|⟨same,less⟩
  · exact Prod.Lex.left _ _ less
  · rw [same]
    exact Prod.Lex.right _ less

/-- The remaining tag bits can address 128 callers. No local row is
    saved, cleared, or overwritten by arithmetic. -/
def tag (pc : Fin 128) : Phase → Fin 256
  | .descending _ => ⟨pc.val,by omega⟩
  | .returning _ => ⟨pc.val+128,by omega⟩

def payload (len : ℕ) (snap : IntervalStorage.Snapshot) : Phase → Payload
  | .descending p => downData len snap p
  | .returning r => upData snap r

def restore (m : Machine) : Phase :=
  if m.tag.val < 128 then .descending (downView m.payload) else .returning (upView m.payload)

def save (len : ℕ) (snap : IntervalStorage.Snapshot) (pc : Fin 128)
    (rows : Slot → List ℤ) (a : Phase) : Machine :=
  ⟨payload len snap a,tag pc a,layout.map rows⟩

theorem recover (len : ℕ) (snap : IntervalStorage.Snapshot) (pc : Fin 128)
    (rows : Slot → List ℤ) (a : Phase) :
    let m := save len snap pc rows a
    restore m = a ∧ m.tag.val%128 = pc.val ∧ m.payload.inner.lists = snap ∧
    m.rows = layout.map rows := by
  have lt := pc.isLt
  cases a with
  | descending p =>
    refine ⟨?_,Nat.mod_eq_of_lt lt,rfl,rfl⟩
    simp only [restore,save,payload,tag,lt,↓reduceIte,down_view]
  | returning r =>
    have ge : ¬pc.val+128 < 128 := by omega
    refine ⟨?_,?_,rfl,rfl⟩
    · simp only [restore,save,payload,tag,ge,↓reduceIte,up_view]
    · change (pc.val+128)%128 = pc.val
      omega

/-- The prior layout admits a full arithmetic image. Its additional
    mathematical fields need never be precomputed by the evaluator. -/
def view (len : ℕ) (a : Phase) (data : Payload) : Phase :=
  match a with
  | .descending _ => .descending (readDown len data)
  | .returning _ => .returning (readUp len data)

theorem image_exists (ad : Admitted d v bits len j) (here : Active j len a)
    (snap : IntervalStorage.Snapshot) :
    ∃ data, Suspension n b d v bits len snap data ∧ data.inner.lists = snap ∧
      view len a data = a := by
  cases a with
  | descending p =>
    obtain ⟨data,active,eq,read⟩ := descent_image (b := b) ad here snap
    exact ⟨data,active,eq,congrArg Phase.descending read⟩
  | returning r =>
    obtain ⟨data,active,eq,read⟩ := return_image (b := b) ad here snap
    exact ⟨data,active,eq,congrArg Phase.returning read⟩

theorem saved_ready (h : Size n b d v bits len) (ad : Admitted d v bits len j)
    (here : Active j len a) {snap : IntervalStorage.Snapshot}
    (lists : IntervalStorage.Valid d snap) : Ready d v bits len (payload len snap a) := by
  cases a with
  | descending p => exact down_ready h ad lists here
  | returning r => exact up_ready h ad lists here

/-- An arithmetic interruption at a real controller prefix. The complete
    shadow image witnesses membership in InUse. The compact image has
    its own independent proof of fit and contains only current data. -/
def Stored (f : ℤ → Bool) (n b d v bits len : ℕ) (st : State) (seq : List Step)
    (pc : Fin 128) (rows : Slot → List ℤ) (a : Phase) :=
  let snap := picture n b st seq
  let m := save len snap pc rows a
  (∃ data, InUse f n b d v bits len st seq ⟨data,m.tag,m.rows⟩ ∧
    data.inner.lists = snap ∧ view len a data = a) ∧
  LiveBank.Valid d v bits len m ∧ encode d v bits len m < 2^space d v bits len ∧
  restore m = a ∧ m.tag.val%128 = pc.val ∧ m.payload.inner.lists = snap ∧
  m.rows = layout.map rows

theorem stored (h : Size n b d v bits len) (ad : Admitted d v bits len j)
    (coverage : CoveredAt f n b d v bits len st seq)
    (pc : Fin 128) (rows : Slot → List ℤ)
    (source : ∀ i, Around f n b d bits len st seq (rows i))
    (here : Active j len a) : Stored f n b d v bits len st seq pc rows a := by
  let snap := picture n b st seq
  obtain ⟨data,active,lists,read⟩ := image_exists (b := b) ad here snap
  have membership : InUse f n b d v bits len st seq ⟨data,tag pc a,layout.map rows⟩ :=
    .load _ _ (.inl active) source
  have valid := (coverage _ membership).1
  have old : IntervalStorage.Valid d data.inner.lists := valid.payload.inner.lists
  rw [lists] at old
  have compact : LiveBank.Valid d v bits len (save len snap pc rows a) :=
    ⟨saved_ready h ad here old,valid.count,valid.locals⟩
  exact ⟨⟨data,membership,lists,read⟩,compact,machine_fits compact,recover _ _ _ _ _⟩

/-- Two readable images with equal codes have equal live data even
    across different caller positions or arithmetic jobs. -/
theorem save_inj {snap other : IntervalStorage.Snapshot} {pc pc' : Fin 128}
    {rows rows' : Slot → List ℤ} (pos : 0 < bits)
    (ok : LiveBank.Valid d v bits len (save len snap pc rows a))
    (ok' : LiveBank.Valid d v bits len (save len other pc' rows' c))
    (eq : encode d v bits len (save len snap pc rows a) =
      encode d v bits len (save len other pc' rows' c)) :
    snap = other ∧ pc = pc' ∧ rows = rows' ∧ a = c := by
  have same := machine_inj pos ok ok' eq
  obtain ⟨av,index,old,fields⟩ := recover len snap pc rows a
  obtain ⟨cv,index',old',fields'⟩ := recover len other pc' rows' c
  rw [same] at av index old fields
  exact ⟨old.symm.trans old',Fin.ext (index.symm.trans index'),
    layout_inj (fields.symm.trans fields'),av.symm.trans cv⟩

/-- Completion and bounded storage are simultaneous, including the
    first state, every possible suspension, the turn and the last result. -/
def SafeRun (f : ℤ → Bool) (n b d v bits len : ℕ) (st : State) (seq : List Step)
    (pc : Fin 128) (rows : Slot → List ℤ) (j : Job n) :=
  Path (Move n) (first j len) (last j len) ∧
  ∀ a, Path (Move n) (first j len) a →
    Stored f n b d v bits len st seq pc rows a ∧
    Path (Move n) a (last j len) ∧
    ((∀ c, ¬Move n a c) ↔ a = last j len) ∧
    ∀ c, Move n a c →
      Stored f n b d v bits len st seq pc rows c ∧
      ((rank c).1 < (rank a).1 ∨ (rank c).1 = (rank a).1 ∧ (rank c).2 < (rank a).2)

theorem safe_run (h : Size n b d v bits len) (ad : Admitted d v bits len j)
    (coverage : CoveredAt f n b d v bits len st seq)
    (pc : Fin 128) (rows : Slot → List ℤ)
    (source : ∀ i, Around f n b d bits len st seq (rows i)) :
    SafeRun f n b d v bits len st seq pc rows j := by
  have entry : Active j len (first j len) := start_tracked _ _
  refine ⟨resume ad entry,?_⟩
  intro a path
  have now := reached ad path
  refine ⟨stored h ad coverage pc rows source now,resume ad now,⟨?_,?_⟩,?_⟩
  · intro stop
    rcases progress ad now with eq|⟨c,step⟩
    · exact eq
    · exact (stop c step).elim
  · intro eq
    rw [eq]
    exact no_move j len
  · intro c step
    exact ⟨stored h ad coverage pc rows source (preserved ad now step),falls ad now step⟩

#print axioms preserved
#print axioms reached
#print axioms falls
#print axioms progress
#print axioms no_move
#print axioms resume
#print axioms recover
#print axioms image_exists
#print axioms saved_ready
#print axioms stored
#print axioms save_inj
#print axioms safe_run

end Cryptopals.ReturnExecution
