import Mathlib.Tactic

set_option autoImplicit false

/-! Sequential reached-work reports. Exceptions keep the state and work
already reached. Query-cache growth and a reusable state potential compose
without assuming that the next operation, or the whole attempt, succeeds. -/
namespace Cryptopals.SchoofReachedWork

structure Report (S E A : Type) where
  result : Except E A
  state : S
  cost : Nat

abbrev Run (S E A : Type) := S → Report S E A

def pureRun {S E A : Type} (value : A) : Run S E A :=
  fun state => ⟨.ok value,state,0⟩

def failRun {S E A : Type} (value : E) : Run S E A :=
  fun state => ⟨.error value,state,0⟩

def bind {S E A B : Type} (first : Run S E A) (next : A → Run S E B) : Run S E B :=
  fun state =>
    let reached := first state
    match reached.result with
    | .error value => ⟨.error value,reached.state,reached.cost+1⟩
    | .ok value =>
        let later := next value reached.state
        ⟨later.result,later.state,reached.cost+later.cost+1⟩

def tick {S E : Type} (amount : Nat) : Run S E Unit :=
  fun state => ⟨.ok (),state,amount⟩

def Spec {S E A : Type} (valid : S → Prop) (count potential : S → Nat)
    (queryBudget : Nat → Nat) (queries arithmetic : Nat) (run : Run S E A)
    (reference : Except E A) (post : A → Prop) : Prop :=
  ∀ state, valid state →
    (run state).result=reference ∧ valid (run state).state ∧
    count (run state).state ≤ count state+queries ∧
    (∀ value, (run state).result=.ok value → post value) ∧
    (run state).cost+potential (run state).state ≤
      arithmetic+queries*queryBudget (count state+queries)+potential state

theorem pure_spec {S E A : Type} (valid : S → Prop) (count potential : S → Nat)
    (queryBudget : Nat → Nat) (value : A) (post : A → Prop) (good : post value) :
    Spec (E := E) valid count potential queryBudget 0 0 (pureRun value) (.ok value) post := by
  intro state hs
  refine ⟨rfl,hs,by simp [pureRun],?_,by simp [pureRun]⟩
  intro other found
  cases found
  exact good

theorem fail_spec {S E A : Type} (valid : S → Prop) (count potential : S → Nat)
    (queryBudget : Nat → Nat) (value : E) (post : A → Prop) :
    Spec valid count potential queryBudget 0 0 (failRun value) (.error value) post := by
  intro state hs
  refine ⟨rfl,hs,by simp [failRun],?_,by simp [failRun]⟩
  intro other found
  cases found

theorem tick_spec {S E : Type} (valid : S → Prop) (count potential : S → Nat)
    (queryBudget : Nat → Nat) (amount : Nat) :
    Spec (E := E) valid count potential queryBudget 0 amount (tick amount) (.ok ()) (fun _ => True) := by
  intro state hs
  exact ⟨rfl,hs,by simp [tick],by simp,by simp [tick]⟩

theorem query_envelope_mono (queryBudget : Nat → Nat) (monotone : Monotone queryBudget)
    (entries small large : Nat) (order : small ≤ large) :
    small*queryBudget (entries+small) ≤ large*queryBudget (entries+large) :=
  Nat.mul_le_mul order (monotone (by omega))

theorem weaken {S E A : Type} (valid : S → Prop) (count potential : S → Nat)
    (queryBudget : Nat → Nat) (monotone : Monotone queryBudget)
    (queries arithmetic moreQueries moreArithmetic : Nat)
    (run : Run S E A) (reference : Except E A) (post : A → Prop)
    (spec : Spec valid count potential queryBudget queries arithmetic run reference post)
    (queryOrder : queries ≤ moreQueries) (workOrder : arithmetic ≤ moreArithmetic) :
    Spec valid count potential queryBudget moreQueries moreArithmetic run reference post := by
  intro state hs
  obtain ⟨erased,frame,growth,returned,work⟩ := spec state hs
  have monotonic := query_envelope_mono queryBudget monotone (count state) queries moreQueries queryOrder
  exact ⟨erased,frame,by omega,returned,by omega⟩

theorem bind_split {S E A B : Type} (first : Run S E A) (next : A → Run S E B)
    (state : S) (value : E) (failed : (first state).result=.error value) :
    bind first next state=⟨.error value,(first state).state,(first state).cost+1⟩ := by
  simp only [bind,failed]

theorem bind_returned {S E A B : Type} (first : Run S E A) (next : A → Run S E B)
    (state : S) (value : A) (returned : (first state).result=.ok value) :
    bind first next state=⟨(next value (first state).state).result,
      (next value (first state).state).state,
      (first state).cost+(next value (first state).state).cost+1⟩ := by
  simp only [bind,returned]

theorem bind_spec {S E A B : Type} (valid : S → Prop) (count potential : S → Nat)
    (queryBudget : Nat → Nat) (monotone : Monotone queryBudget)
    (queries arithmetic laterQueries laterArithmetic : Nat)
    (first : Run S E A) (next : A → Run S E B)
    (reference : Except E A) (laterReference : A → Except E B)
    (middle : A → Prop) (post : B → Prop)
    (head : Spec valid count potential queryBudget queries arithmetic first reference middle)
    (tail : ∀ value, middle value →
      Spec valid count potential queryBudget laterQueries laterArithmetic
        (next value) (laterReference value) post) :
    Spec valid count potential queryBudget (queries+laterQueries) (arithmetic+laterArithmetic+1)
      (bind first next) (reference.bind laterReference) post := by
  intro state hs
  obtain ⟨erased,frame,growth,returned,work⟩ := head state hs
  have firstWork : queries*queryBudget (count state+queries) ≤
      queries*queryBudget (count state+(queries+laterQueries)) :=
    Nat.mul_le_mul_left _ (monotone (by omega))
  cases found : (first state).result with
  | error value =>
      have ref : reference=.error value := erased.symm.trans found
      rw [bind_split first next state value found,ref]
      refine ⟨rfl,frame,by simpa only using (show count (first state).state ≤ count state+(queries+laterQueries) by omega),
        ?_,?_⟩
      · intro other impossible
        cases impossible
      · dsimp only
        have expansion : (queries+laterQueries)*queryBudget (count state+(queries+laterQueries))=
            queries*queryBudget (count state+(queries+laterQueries))+
            laterQueries*queryBudget (count state+(queries+laterQueries)) := by ring
        rw [expansion]
        omega
  | ok value =>
      have ref : reference=.ok value := erased.symm.trans found
      have good := returned value found
      obtain ⟨laterErased,laterFrame,laterGrowth,laterReturned,laterWork⟩ :=
        tail value good (first state).state frame
      have secondWork : laterQueries*queryBudget (count (first state).state+laterQueries) ≤
          laterQueries*queryBudget (count state+(queries+laterQueries)) :=
        Nat.mul_le_mul_left _ (monotone (by omega))
      rw [bind_returned first next state value found,ref]
      refine ⟨laterErased,laterFrame,by dsimp only; omega,laterReturned,?_⟩
      dsimp only
      have expansion : (queries+laterQueries)*queryBudget (count state+(queries+laterQueries))=
          queries*queryBudget (count state+(queries+laterQueries))+
          laterQueries*queryBudget (count state+(queries+laterQueries)) := by ring
      rw [expansion]
      omega

theorem post_weaken {S E A : Type} (valid : S → Prop) (count potential : S → Nat)
    (queryBudget : Nat → Nat) (queries arithmetic : Nat) (run : Run S E A)
    (reference : Except E A) (post weaker : A → Prop)
    (spec : Spec valid count potential queryBudget queries arithmetic run reference post)
    (implies : ∀ value, post value → weaker value) :
    Spec valid count potential queryBudget queries arithmetic run reference weaker := by
  intro state hs
  obtain ⟨erased,frame,growth,returned,work⟩ := spec state hs
  exact ⟨erased,frame,growth,fun value found => implies value (returned value found),work⟩

end Cryptopals.SchoofReachedWork
