import SEAAtkinCandidateRowMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The complete ordered traversal. Each reached trace pays the raw
discriminant/Euler row, loop comparison/increment and output control.
Charging the append price also for a rejected row is a conservative
upper bound; no failed row is omitted. The once-only final copy is paid
by the public caller, separately from this scan. -/
namespace Cryptopals.SEAAtkinCandidateTraversalWork

open SchoofCrtStepWork

structure Report where
  values : List Nat
  work : Nat
  rows : Nat
  matrixCalls : Nat
  properChecks : Nat

def controlCost (ell trace : Nat) : Nat :=
  charge (trace : Int) (ell : Int)+charge (trace : Int) 1+charge (trace : Int) 0+10

def controlBudget (ell : Nat) : Nat := 3*(2*(ell.size+1)+1)^2+10

def scan (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) (divisors : List Nat) : List Nat→Report
  | [] => ⟨[],1,0,0,0⟩
  | trace::rest =>
      let row := SEAAtkinCandidateRowWork.compute host ell determinant order trace divisors
      let later := scan host ell determinant order divisors rest
      ⟨if row.passed then trace::later.values else later.values,
        row.work+controlCost ell trace+later.work+3,later.rows+1,
        row.matrixCalls+later.matrixCalls,row.properChecks+later.properChecks⟩

def unitBudget (ell order : Nat) : Nat := SEAAtkinCandidateRowWork.budget ell order+controlBudget ell+3

attribute [local irreducible] SEAAtkinCandidateRowWork.compute SEAAtkinCandidateRowWork.budget

theorem control_cost (ell trace : Nat) (within : trace<ell) : controlCost ell trace≤controlBudget ell := by
  let h := ell.size+1
  have ht : (trace : Int).natAbs.size≤h := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size within.le).trans (by unfold h; omega)
  have he : (ell : Int).natAbs.size≤h := by simp only [Int.natAbs_natCast]; unfold h; omega
  have hz : (0 : Int).natAbs.size≤h := by simp
  have ho : (1 : Int).natAbs.size≤h := by change 1≤h; unfold h; omega
  have first := charge_bound (trace : Int) (ell : Int) h ht he
  have second := charge_bound (trace : Int) 1 h ht ho
  have third := charge_bound (trace : Int) 0 h ht hz
  unfold controlCost controlBudget
  change _≤3*(2*h+1)^2+10
  omega

theorem values_filter (host : Bool) (ell : Nat) (determinant : Int) (order : Nat)
    (divisors traces : List Nat) :
    (scan host ell determinant order divisors traces).values=
      traces.filter (fun trace => (SEAAtkinCandidateRowWork.compute host ell determinant order trace divisors).passed) := by
  induction traces with
  | nil => rfl
  | cons trace rest ih =>
      simp only [scan,List.filter_cons]
      rw [ih]

theorem rows_exact (host : Bool) (ell : Nat) (determinant : Int) (order : Nat)
    (divisors traces : List Nat) : (scan host ell determinant order divisors traces).rows=traces.length := by
  induction traces with
  | nil => rfl
  | cons trace rest ih => simpa only [scan,List.length_cons] using congrArg (fun n => n+1) ih

theorem call_bounds (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) (positive : 0<order)
    (traces : List Nat) :
    (scan host ell determinant order (SEAAtkinDivisorPrograms.compute host order).factors traces).matrixCalls≤traces.length*order.size ∧
    (scan host ell determinant order (SEAAtkinDivisorPrograms.compute host order).factors traces).properChecks≤traces.length*(order.size-1) := by
  induction traces with
  | nil => simp [scan]
  | cons trace rest ih =>
      have row := SEAAtkinCandidateRowMeaning.original_call_bounds host ell determinant order trace positive
      simp only [scan,List.length_cons,Nat.add_mul,Nat.one_mul]
      constructor <;> omega

theorem complete_cost (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (canonical : 0≤determinant ∧ determinant<ell) (order : Nat)
    (traces : List Nat) (within : ∀ trace∈traces,trace<ell) :
    (scan host ell determinant order (SEAAtkinDivisorPrograms.compute host order).factors traces).work≤
      traces.length*unitBudget ell order+1 := by
  induction traces with
  | nil => simp only [scan,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons trace rest ih =>
      let row := SEAAtkinCandidateRowWork.compute host ell determinant order trace (SEAAtkinDivisorPrograms.compute host order).factors
      let tail := scan host ell determinant order (SEAAtkinDivisorPrograms.compute host order).factors rest
      have priced : row.work≤SEAAtkinCandidateRowWork.budget ell order :=
        SEAAtkinCandidateRowMeaning.original_cost host ell large determinant canonical order trace (within trace List.mem_cons_self)
      have control := control_cost ell trace (within trace List.mem_cons_self)
      have later : tail.work≤rest.length*unitBudget ell order+1 :=
        ih (fun t member => within t (List.mem_cons_of_mem trace member))
      change row.work+controlCost ell trace+tail.work+3≤(rest.length+1)*unitBudget ell order+1
      rw [Nat.add_mul,Nat.one_mul]
      unfold unitBudget at *
      omega

end Cryptopals.SEAAtkinCandidateTraversalWork
