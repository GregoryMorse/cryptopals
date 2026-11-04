import SEAElkiesSignedOppositeWork

set_option autoImplicit false

/-! Always negate and compare the negative point. The subtraction and
second append occur only after a true negative comparison. Every split
keeps the negation and earlier comparison work in its reached report. -/
namespace Cryptopals.SEAElkiesSignedNegativeWork

open SchoofPointRuntime SchoofPointScheduleBounds SchoofPointBranchRules SchoofReachedWork

abbrev Point := SEAElkiesSignedOppositeWork.Point

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def compare (ctx : Context p height width) (ell scalar : Nat)
    (frobenius opposite : Point) (history : List Nat) : Run Runtime SchoofPairProductWork.Value (List Nat) :=
  bind (SchoofPointEqualityWork.samePoint ctx frobenius opposite)
    (fun matched => SEAElkiesSignedMatchesWork.negative matched ell scalar history)

noncomputable def compareReference (ctx : Context p height width) (ell scalar : Nat)
    (frobenius opposite : Point) (history : List Nat) : Except SchoofPairProductWork.Value (List Nat) :=
  (SchoofPointEqualityWork.sameReference ctx frobenius opposite).bind
    (fun matched => .ok (SEAElkiesSignedMatchesWork.append matched (ell-scalar) history))

def compareBudget (ctx : Context p height width) (bits count counterBits : Nat) : Nat :=
  SchoofPointEqualityWork.sameBudget ctx+SEAElkiesSignedMatchesWork.appendBudget bits count counterBits+(2*bits+1)^2+5

theorem compare_checked (ctx : Context p height width) (bits count counterBits ell scalar : Nat)
    (ellBound : ell.size ≤ bits) (scalarBound : scalar.size ≤ bits)
    (frobenius opposite : Point) (hf : GoodPoint p height width frobenius) (ho : GoodPoint p height width opposite)
    (history : List Nat) (good : SEAElkiesSignedMatchesWork.Good bits count history)
    (counterBound : count.size ≤ counterBits) :
    Checked ctx 4 (compareBudget ctx bits count counterBits) (compare ctx ell scalar frobenius opposite history)
      (compareReference ctx ell scalar frobenius opposite history) (SEAElkiesSignedMatchesWork.Good bits (count+1)) := by
  have joined := checked_bind ctx 4 (SchoofPointEqualityWork.sameBudget ctx) 0
    (SEAElkiesSignedMatchesWork.appendBudget bits count counterBits+(2*bits+1)^2+4)
    (SchoofPointEqualityWork.samePoint ctx frobenius opposite)
    (fun matched => SEAElkiesSignedMatchesWork.negative matched ell scalar history)
    (SchoofPointEqualityWork.sameReference ctx frobenius opposite)
    (fun matched => .ok (SEAElkiesSignedMatchesWork.append matched (ell-scalar) history))
    (fun _ => True) (SEAElkiesSignedMatchesWork.Good bits (count+1))
    (SchoofPointEqualityWork.same_checked ctx frobenius opposite hf ho)
    (fun matched _ => SEAElkiesSignedMatchesWork.negative_checked ctx bits count counterBits matched
      ell scalar ellBound scalarBound history good counterBound)
  simpa only [compare,compareReference,compareBudget,Nat.add_zero,Nat.add_assoc] using joined

noncomputable def execute (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) : Run Runtime SchoofPairProductWork.Value (List Nat) :=
  bind (SEAElkiesSignedOppositeWork.execute ctx current)
    (fun opposite => compare ctx ell scalar frobenius opposite history)

noncomputable def reference (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) : Except SchoofPairProductWork.Value (List Nat) :=
  compareReference ctx ell scalar frobenius (SEAElkiesSignedOppositeWork.reference p current) history

def budget (ctx : Context p height width) (bits count counterBits : Nat) : Nat :=
  SEAElkiesSignedOppositeWork.budget height width+compareBudget ctx bits count counterBits+1

theorem checked (ctx : Context p height width) (bits count counterBits ell scalar : Nat)
    (ellBound : ell.size ≤ bits) (scalarBound : scalar.size ≤ bits)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history : List Nat) (good : SEAElkiesSignedMatchesWork.Good bits count history)
    (counterBound : count.size ≤ counterBits) :
    Checked ctx 4 (budget ctx bits count counterBits) (execute ctx ell scalar frobenius current history)
      (reference ctx ell scalar frobenius current history) (SEAElkiesSignedMatchesWork.Good bits (count+1)) := by
  have joined := checked_bind_known ctx 0 (SEAElkiesSignedOppositeWork.budget height width)
    4 (compareBudget ctx bits count counterBits) (SEAElkiesSignedOppositeWork.execute ctx current)
    (fun opposite => compare ctx ell scalar frobenius opposite history)
    (SEAElkiesSignedOppositeWork.reference p current) (reference ctx ell scalar frobenius current history)
    (GoodPoint p height width) (SEAElkiesSignedMatchesWork.Good bits (count+1))
    (SEAElkiesSignedOppositeWork.checked ctx current hc)
    (fun oppositeGood => compare_checked ctx bits count counterBits ell scalar ellBound scalarBound
      frobenius (SEAElkiesSignedOppositeWork.reference p current) hf oppositeGood history good counterBound)
  simpa only [execute,budget,Nat.zero_add] using joined

theorem reference_error (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) (value : SchoofPairProductWork.Value)
    (failed : reference ctx ell scalar frobenius current history=.error value) :
    SchoofPointRuntime.uncached ctx value=none := by
  unfold reference compareReference at failed
  cases found : SchoofPointEqualityWork.sameReference ctx frobenius (SEAElkiesSignedOppositeWork.reference p current) with
  | error split =>
      rw [found] at failed
      have same : split=value := Except.error.inj failed
      subst value
      exact SchoofPointEqualityWork.same_split_query ctx frobenius _ split found
  | ok matched => rw [found] at failed; cases failed

end Cryptopals.SEAElkiesSignedNegativeWork
