import SEAElkiesSignedNegativeWork

set_option autoImplicit false

/-! Positive comparison, reached append, opposite construction and the
negative comparison always occur in source order. A positive match does
not skip the second comparison. Errors preserve all reached work/state. -/
namespace Cryptopals.SEAElkiesSignedComparisonsWork

open SchoofPointRuntime SchoofPointScheduleBounds SchoofPointBranchRules SchoofReachedWork

abbrev Point := SEAElkiesSignedOppositeWork.Point

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def execute (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) : Run Runtime SchoofPairProductWork.Value (List Nat) :=
  bind (SchoofPointEqualityWork.samePoint ctx frobenius current) (fun matched =>
    bind (SEAElkiesSignedMatchesWork.remember matched scalar history)
      (fun saved => SEAElkiesSignedNegativeWork.execute ctx ell scalar frobenius current saved))

noncomputable def reference (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) : Except SchoofPairProductWork.Value (List Nat) :=
  (SchoofPointEqualityWork.sameReference ctx frobenius current).bind (fun matched =>
    SEAElkiesSignedNegativeWork.reference ctx ell scalar frobenius current
      (SEAElkiesSignedMatchesWork.append matched scalar history))

def budget (ctx : Context p height width) (bits count counterBits : Nat) : Nat :=
  SchoofPointEqualityWork.sameBudget ctx+SEAElkiesSignedMatchesWork.appendBudget bits count counterBits+4+
    SEAElkiesSignedNegativeWork.budget ctx bits (count+1) counterBits+2

theorem checked (ctx : Context p height width) (bits count counterBits ell scalar : Nat)
    (ellBound : ell.size ≤ bits) (scalarBound : scalar.size ≤ bits)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history : List Nat) (good : SEAElkiesSignedMatchesWork.Good bits count history)
    (counterBound : (count+1).size ≤ counterBits) :
    Checked ctx 8 (budget ctx bits count counterBits) (execute ctx ell scalar frobenius current history)
      (reference ctx ell scalar frobenius current history) (SEAElkiesSignedMatchesWork.Good bits (count+2)) := by
  have initialCounter : count.size ≤ counterBits := (Nat.size_le_size (by omega : count ≤ count+1)).trans counterBound
  have tail (matched : Bool) :
      Checked ctx 4 (SEAElkiesSignedMatchesWork.appendBudget bits count counterBits+4+
          SEAElkiesSignedNegativeWork.budget ctx bits (count+1) counterBits+1)
        (bind (SEAElkiesSignedMatchesWork.remember matched scalar history)
          (fun saved => SEAElkiesSignedNegativeWork.execute ctx ell scalar frobenius current saved))
        (SEAElkiesSignedNegativeWork.reference ctx ell scalar frobenius current
          (SEAElkiesSignedMatchesWork.append matched scalar history)) (SEAElkiesSignedMatchesWork.Good bits (count+2)) := by
    have joined := checked_bind_known ctx 0 (SEAElkiesSignedMatchesWork.appendBudget bits count counterBits+4)
      4 (SEAElkiesSignedNegativeWork.budget ctx bits (count+1) counterBits)
      (SEAElkiesSignedMatchesWork.remember matched scalar history)
      (fun saved => SEAElkiesSignedNegativeWork.execute ctx ell scalar frobenius current saved)
      (SEAElkiesSignedMatchesWork.append matched scalar history)
      (SEAElkiesSignedNegativeWork.reference ctx ell scalar frobenius current (SEAElkiesSignedMatchesWork.append matched scalar history))
      (SEAElkiesSignedMatchesWork.Good bits (count+1)) (SEAElkiesSignedMatchesWork.Good bits (count+2))
      (SEAElkiesSignedMatchesWork.remember_checked ctx bits count counterBits matched scalar scalarBound history good initialCounter)
      (fun savedGood => SEAElkiesSignedNegativeWork.checked ctx bits (count+1) counterBits ell scalar ellBound scalarBound
        frobenius current hf hc _ savedGood counterBound)
    simpa only [Nat.zero_add] using joined
  have joined := checked_bind ctx 4 (SchoofPointEqualityWork.sameBudget ctx) 4
    (SEAElkiesSignedMatchesWork.appendBudget bits count counterBits+4+
      SEAElkiesSignedNegativeWork.budget ctx bits (count+1) counterBits+1)
    (SchoofPointEqualityWork.samePoint ctx frobenius current)
    (fun matched => bind (SEAElkiesSignedMatchesWork.remember matched scalar history)
      (fun saved => SEAElkiesSignedNegativeWork.execute ctx ell scalar frobenius current saved))
    (SchoofPointEqualityWork.sameReference ctx frobenius current)
    (fun matched => SEAElkiesSignedNegativeWork.reference ctx ell scalar frobenius current
      (SEAElkiesSignedMatchesWork.append matched scalar history)) (fun _ => True)
    (SEAElkiesSignedMatchesWork.Good bits (count+2))
    (SchoofPointEqualityWork.same_checked ctx frobenius current hf hc) (fun matched _ => tail matched)
  simpa [execute,reference,budget,Nat.add_assoc] using joined

theorem returned_iff (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history result : List Nat) :
    reference ctx ell scalar frobenius current history=.ok result ↔
      ∃ positive negative,
        SchoofPointEqualityWork.sameReference ctx frobenius current=.ok positive ∧
        SchoofPointEqualityWork.sameReference ctx frobenius (SEAElkiesSignedOppositeWork.reference p current)=.ok negative ∧
        result=SEAElkiesSignedMatchesWork.append negative (ell-scalar)
          (SEAElkiesSignedMatchesWork.append positive scalar history) := by
  cases hp : SchoofPointEqualityWork.sameReference ctx frobenius current <;>
    cases hn : SchoofPointEqualityWork.sameReference ctx frobenius (SEAElkiesSignedOppositeWork.reference p current) <;>
    simp [reference,SEAElkiesSignedNegativeWork.reference,SEAElkiesSignedNegativeWork.compareReference,hp,hn,Except.bind,eq_comm]

theorem error_iff (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) (value : SchoofPairProductWork.Value) :
    reference ctx ell scalar frobenius current history=.error value ↔
      SchoofPointEqualityWork.sameReference ctx frobenius current=.error value ∨
      ∃ positive, SchoofPointEqualityWork.sameReference ctx frobenius current=.ok positive ∧
        SchoofPointEqualityWork.sameReference ctx frobenius (SEAElkiesSignedOppositeWork.reference p current)=.error value := by
  cases hp : SchoofPointEqualityWork.sameReference ctx frobenius current <;>
    cases hn : SchoofPointEqualityWork.sameReference ctx frobenius (SEAElkiesSignedOppositeWork.reference p current) <;>
    simp [reference,SEAElkiesSignedNegativeWork.reference,SEAElkiesSignedNegativeWork.compareReference,hp,hn,Except.bind,eq_comm]

theorem reference_error (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) (value : SchoofPairProductWork.Value)
    (failed : reference ctx ell scalar frobenius current history=.error value) : uncached ctx value=none := by
  rcases (error_iff ctx ell scalar frobenius current history value).mp failed with positive|⟨_,_,negative⟩
  · exact SchoofPointEqualityWork.same_split_query ctx frobenius current value positive
  · exact SchoofPointEqualityWork.same_split_query ctx frobenius _ value negative

theorem returned_range (ctx : Context p height width) (ell scalar : Nat)
    (positive : 0 < scalar) (half : 2*scalar < ell) (frobenius current : Point) (history result : List Nat)
    (before : ∀ value ∈ history, 0 < value ∧ value < ell)
    (returned : reference ctx ell scalar frobenius current history=.ok result) :
    ∀ value ∈ result, 0 < value ∧ value < ell := by
  obtain ⟨plus,minus,_,_,rfl⟩ := (returned_iff ctx ell scalar frobenius current history result).mp returned
  have labels := SEAElkiesSignedMatchesWork.signed_labels ell scalar positive half
  apply SEAElkiesSignedMatchesWork.append_range ell minus (ell-scalar) ⟨by omega,labels.2.2.1⟩
  exact SEAElkiesSignedMatchesWork.append_range ell plus scalar ⟨positive,by omega⟩ history before

theorem returned_length (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history result : List Nat)
    (returned : reference ctx ell scalar frobenius current history=.ok result) :
    ∃ plus minus : Bool, result.length=history.length+(if plus then 1 else 0)+(if minus then 1 else 0) := by
  obtain ⟨plus,minus,_,_,rfl⟩ := (returned_iff ctx ell scalar frobenius current history result).mp returned
  exact ⟨plus,minus,by rw [SEAElkiesSignedMatchesWork.append_length,SEAElkiesSignedMatchesWork.append_length]⟩

theorem positive_split_prefix (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) (state : Runtime) (value : SchoofPairProductWork.Value)
    (failed : (SchoofPointEqualityWork.samePoint ctx frobenius current state).result=.error value) :
    execute ctx ell scalar frobenius current history state=
      ⟨.error value,(SchoofPointEqualityWork.samePoint ctx frobenius current state).state,
        (SchoofPointEqualityWork.samePoint ctx frobenius current state).cost+1⟩ :=
  bind_split _ _ state value failed

theorem negative_split_prefix (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) (state : Runtime) (positive : Bool)
    (value : SchoofPairProductWork.Value)
    (firstReply : (SchoofPointEqualityWork.samePoint ctx frobenius current state).result=.ok positive)
    (oppositeReply :
      (SEAElkiesSignedOppositeWork.execute ctx current
        (SEAElkiesSignedMatchesWork.remember positive scalar history
          (SchoofPointEqualityWork.samePoint ctx frobenius current state).state).state).result=
          .ok (SEAElkiesSignedOppositeWork.reference p current))
    (failed :
      (SchoofPointEqualityWork.samePoint ctx frobenius (SEAElkiesSignedOppositeWork.reference p current)
        (SEAElkiesSignedOppositeWork.execute ctx current
          (SEAElkiesSignedMatchesWork.remember positive scalar history
            (SchoofPointEqualityWork.samePoint ctx frobenius current state).state).state).state).result=.error value) :
    let first := SchoofPointEqualityWork.samePoint ctx frobenius current state
    let saved := SEAElkiesSignedMatchesWork.remember positive scalar history first.state
    let opposite := SEAElkiesSignedOppositeWork.execute ctx current saved.state
    let second := SchoofPointEqualityWork.samePoint ctx frobenius (SEAElkiesSignedOppositeWork.reference p current) opposite.state
    execute ctx ell scalar frobenius current history state=
      ⟨.error value,second.state,first.cost+saved.cost+opposite.cost+second.cost+4⟩ := by
  unfold execute SEAElkiesSignedNegativeWork.execute SEAElkiesSignedNegativeWork.compare
  rw [bind_returned _ _ state positive firstReply]
  rw [bind_returned _ _ _ (SEAElkiesSignedMatchesWork.append positive scalar history) rfl]
  rw [bind_returned _ _ _ (SEAElkiesSignedOppositeWork.reference p current) oppositeReply]
  rw [bind_split _ _ _ value failed]
  simp only [Nat.add_assoc]

end Cryptopals.SEAElkiesSignedComparisonsWork
