import SEAAtkinFrobeniusScanBounds

set_option autoImplicit false
set_option Elab.async false

/-! Consecutive Frobenius requests share both caches. No call discards
the prior powers or resets the reciprocal. Requests include rejected
candidate orders and proper-suborders, with no acceptance hypothesis. -/
namespace Cryptopals.SEAAtkinFrobeniusCallsWork

open SchoofSignedProductWork SchoofModularProductWork
open SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusStepWork SEAAtkinFrobeniusScanWork

def largest : List Nat→Nat
  | [] => 0
  | current::rest => max current.size (largest rest)

def totalBits : List Nat→Nat
  | [] => 0
  | current::rest => current.size+totalBits rest

def totalOnes : List Nat→Nat
  | [] => 0
  | current::rest => SchoofBinaryPowerWork.ones current+totalOnes rest

theorem total_ones_bound (requests : List Nat) : totalOnes requests≤totalBits requests := by
  induction requests with
  | nil => exact Nat.le_refl _
  | cons current rest ih => exact Nat.add_le_add (SchoofBinaryPowerWork.ones_bound current) ih

structure Report where
  state : Runtime
  values : List (List Int)
  cost : Nat
  extensions : Nat
  selected : Nat
  rounds : Nat

noncomputable def calls (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) : List Nat→Runtime→Report
  | [],state => ⟨state,[],1,0,0,0⟩
  | iterations::rest,state =>
      let current := scan host p input 0 iterations x state
      let later := calls host p input rest current.state
      ⟨later.state,current.value::later.values,
        current.cost+later.cost+input.initial.length+SchoofBinaryPowerWork.bitCost iterations+9,
        current.extensions+later.extensions,current.selected+later.selected,current.rounds+later.rounds⟩

def setupBudget (width cap : Nat) : Nat := width+SchoofBinaryPowerWork.bitBudget cap+10

theorem output_length (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) (state : Runtime) :
    (calls host p input requests state).values.length=requests.length := by
  induction requests generalizing state with
  | nil => rfl
  | cons current rest ih => exact congrArg Nat.succ (ih _)

theorem rounds_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) (state : Runtime) :
    (calls host p input requests state).rounds=totalBits requests := by
  induction requests generalizing state with
  | nil => rfl
  | cons current rest ih => simp only [calls,SEAAtkinFrobeniusScanWork.rounds_exact,ih,totalBits]

theorem selected_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) (state : Runtime) :
    (calls host p input requests state).selected=totalOnes requests := by
  induction requests generalizing state with
  | nil => rfl
  | cons current rest ih => simp only [calls,SEAAtkinFrobeniusScanWork.selected_exact,ih,totalOnes]

theorem length_max (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) (state : Runtime) :
    (calls host p input requests state).state.powers.length=max state.powers.length (largest requests) := by
  induction requests generalizing state with
  | nil => simp only [calls,largest,Nat.max_zero]
  | cons current rest ih =>
      simp only [calls,ih,SEAAtkinFrobeniusScanWork.length_max host p input 0 current x state (Nat.zero_le _),Nat.zero_add,largest]
      omega

theorem extensions_balance (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) (state : Runtime) :
    (calls host p input requests state).state.powers.length=state.powers.length+(calls host p input requests state).extensions := by
  induction requests generalizing state with
  | nil => simp only [calls,Nat.add_zero]
  | cons current rest ih =>
      have first := SEAAtkinFrobeniusScanWork.extensions_balance host p input 0 current x state
      have later := ih (scan host p input 0 current x state).state
      change (calls host p input rest (scan host p input 0 current x state).state).state.powers.length=
        state.powers.length+((scan host p input 0 current x state).extensions+
          (calls host p input rest (scan host p input 0 current x state).state).extensions)
      omega

theorem reciprocal (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) (state : Runtime)
    (correct : Reciprocal p input.initial state.cache) : Reciprocal p input.initial (calls host p input requests state).state.cache := by
  induction requests generalizing state with
  | nil => exact correct
  | cons current rest ih => exact ih _ (SEAAtkinFrobeniusScanWork.reciprocal host p input 0 current x state correct)

theorem closed (host : Bool) (p cap : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) (state : Runtime)
    (length : state.powers.length≤cap) (within : largest requests≤cap) (safe : BoundedRuntime p input.initial.length state) :
    (∀ values∈(calls host p input requests state).values,Bounded p.size input.initial.length values) ∧
      BoundedRuntime p input.initial.length (calls host p input requests state).state ∧
        (calls host p input requests state).cost≤
          (calls host p input requests state).extensions*growthBudget host p input.initial.length cap+
            (calls host p input requests state).selected*selectionBudget host p input.initial.length cap+
              totalBits requests*SEAAtkinFrobeniusScanBounds.roundBudget cap+requests.length*setupBudget input.initial.length cap+1 := by
  induction requests generalizing state with
  | nil =>
      refine ⟨?_,safe,?_⟩
      · intro values member; cases member
      · simp only [calls,totalBits,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons iterations rest ih =>
      let current := scan host p input 0 iterations x state
      have firstWithin : iterations.size≤cap := (Nat.le_max_left _ _).trans within
      have restWithin : largest rest≤cap := (Nat.le_max_right _ _).trans within
      have first := SEAAtkinFrobeniusScanBounds.closed host p cap input 0 iterations x state (Nat.zero_le _) length
        (by simpa only [Nat.zero_add] using firstWithin) (x_bound p _ input.large) safe
      have currentLength : current.state.powers.length≤cap := by
        rw [SEAAtkinFrobeniusScanWork.length_max host p input 0 iterations x state (Nat.zero_le _)]
        simp only [Nat.zero_add]
        omega
      have later := ih current.state currentLength restWithin first.2.1
      refine ⟨?_,later.2.1,?_⟩
      · intro values member
        rcases List.mem_cons.mp member with same | remaining
        · subst values; exact first.1
        · exact later.1 values remaining
      · let tail := calls host p input rest current.state
        have firstCost : current.cost≤current.extensions*growthBudget host p input.initial.length cap+
          current.selected*selectionBudget host p input.initial.length cap+
            iterations.size*SEAAtkinFrobeniusScanBounds.roundBudget cap+1 := first.2.2
        have laterCost : tail.cost≤tail.extensions*growthBudget host p input.initial.length cap+
          tail.selected*selectionBudget host p input.initial.length cap+
            totalBits rest*SEAAtkinFrobeniusScanBounds.roundBudget cap+rest.length*setupBudget input.initial.length cap+1 := later.2.2
        have setup := SchoofBinaryPowerWork.bit_cost_bound iterations cap firstWithin
        change current.cost+tail.cost+input.initial.length+SchoofBinaryPowerWork.bitCost iterations+9≤
          (current.extensions+tail.extensions)*growthBudget host p input.initial.length cap+
            (current.selected+tail.selected)*selectionBudget host p input.initial.length cap+
              (iterations.size+totalBits rest)*SEAAtkinFrobeniusScanBounds.roundBudget cap+
                (rest.length+1)*setupBudget input.initial.length cap+1
        simp only [Nat.add_mul,Nat.one_mul]
        unfold setupBudget at *
        omega

end Cryptopals.SEAAtkinFrobeniusCallsWork
