import SEAKernelPowerBuffers

set_option autoImplicit false
set_option Elab.async false

/-! The complete retained table U^0,...,U^d. Arrays are appended by reference;
the append reserve allows a capacity move of all existing table references.
It does not repeatedly copy coefficient arrays. Multiplication and control
budgets are generated from degree and modulus, with no cost callbacks. -/
namespace Cryptopals.SEAKernelPowerPrograms

structure State where
  current : List Int
  retained : Nat → List Int

structure Report where
  state : State
  work : Nat

def initial (degree : Nat) : State :=
  let first := SEAKernelPowerBuffers.one degree
  ⟨first,fun i => if i=0 then first else []⟩

def appendWork (index : Nat) : Nat := 2*(index+1)+4

def run (csharp : Bool) (p degree : Nat) (base : List Int) : Nat → Report
  | 0 => ⟨initial degree,SEAKernelSeriesPrograms.expPrepareWork csharp degree+5⟩
  | count+1 =>
      let before := run csharp p degree base count
      let made := SEAKernelMultiplyWork.compute csharp p before.state.current base (degree+1)
      ⟨⟨made.values,Function.update before.state.retained (count+1) made.values⟩,
        before.work+made.work+appendWork (count+1)+SEAKernelSeriesPrograms.control degree (count+1)⟩

def budget (p degree count : Nat) : Nat :=
  SEAKernelSeriesPrograms.expPrepareBudget degree+5+
    count*(SEAKernelMultiplyWork.budget p p.size p.size (degree+1)+2*(degree+1)+2*SEAKernelSeriesPrograms.counterBudget degree+10)

attribute [local irreducible] SEAKernelMultiplyWork.compute SEAKernelMultiplyWork.budget
attribute [local irreducible] SEAKernelSeriesPrograms.expPrepareBudget SEAKernelSeriesPrograms.counterBudget

theorem current_length (csharp : Bool) (p degree : Nat) (base : List Int) (count : Nat) :
    (run csharp p degree base count).state.current.length=degree+1 := by
  cases count with
  | zero => exact SEAKernelPowerBuffers.one_length degree
  | succ count => exact SEAKernelMultiplyWork.result_length csharp p _ base (degree+1)

theorem current_canonical (csharp : Bool) (p degree : Nat) (large : 1<p) (base : List Int) (count : Nat) :
    SEAKernelNormalizeWork.Canonical p (run csharp p degree base count).state.current := by
  cases count with
  | zero => exact SEAKernelPowerBuffers.one_canonical p degree large
  | succ count => exact SEAKernelMultiplyWork.result_canonical csharp p (by omega) _ base (degree+1)

theorem current_bits (csharp : Bool) (p degree : Nat) (large : 1<p) (base : List Int) (count : Nat) :
    SEASeriesReductionWork.Bounded (run csharp p degree base count).state.current p.size :=
  SEAKernelNormalizeWork.canonical_bits p _ (current_canonical csharp p degree large base count)

theorem complete_cost (csharp : Bool) (p degree count : Nat) (large : 1<p) (within : count ≤ degree)
    (base : List Int) (bounded : SEASeriesReductionWork.Bounded base p.size) :
    (run csharp p degree base count).work ≤ budget p degree count := by
  induction count with
  | zero =>
    have initialCost := SEAKernelSeriesPrograms.exp_prepare_cost csharp degree
    change SEAKernelSeriesPrograms.expPrepareWork csharp degree+5 ≤ _
    simpa only [budget,Nat.zero_mul,Nat.add_zero,SEAKernelSeriesPrograms.expPrepare] using Nat.add_le_add_right initialCost 5
  | succ count ih =>
    have earlier := ih (by omega)
    have multiply := SEAKernelMultiplyWork.complete_cost csharp p p.size p.size (by omega)
      (run csharp p degree base count).state.current base (degree+1) (current_bits csharp p degree large base count) bounded
    have controls := SEAKernelSeriesPrograms.control_cost degree degree (count+1) (Nat.le_refl _) (by omega)
    have append : appendWork (count+1) ≤ 2*(degree+1)+4 := by unfold appendWork; omega
    rw [run]
    dsimp only
    simp only [budget,Nat.add_mul,Nat.one_mul] at *
    omega

theorem retained_last (csharp : Bool) (p degree : Nat) (base : List Int) (count : Nat) :
    (run csharp p degree base count).state.retained count=(run csharp p degree base count).state.current := by
  cases count with
  | zero => rfl
  | succ count => exact Function.update_self _ _ _

theorem retained_previous (csharp : Bool) (p degree : Nat) (base : List Int) (count i : Nat) (within : i ≤ count) :
    (run csharp p degree base (count+1)).state.retained i=(run csharp p degree base count).state.retained i := by
  exact Function.update_of_ne (by omega : i≠count+1) _ _

theorem retained_at (csharp : Bool) (p degree : Nat) (base : List Int) (count i : Nat) (within : i ≤ count) :
    (run csharp p degree base count).state.retained i=(run csharp p degree base i).state.current := by
  induction count with
  | zero =>
    have same : i=0 := by omega
    subst i
    exact retained_last csharp p degree base 0
  | succ count ih =>
    by_cases here : i=count+1
    · subst i; exact retained_last csharp p degree base (count+1)
    · rw [retained_previous csharp p degree base count i (by omega)]
      exact ih (by omega)

theorem retained_future (csharp : Bool) (p degree : Nat) (base : List Int) (count i : Nat) (future : count < i) :
    (run csharp p degree base count).state.retained i=[] := by
  induction count with
  | zero => simp only [run,initial,ite_eq_right (by omega : i≠0)]
  | succ count ih =>
    rw [run]
    dsimp only
    rw [Function.update_of_ne (by omega : i≠count+1)]
    exact ih (by omega)

theorem retained_length (csharp : Bool) (p degree : Nat) (base : List Int) (count i : Nat) (within : i ≤ count) :
    ((run csharp p degree base count).state.retained i).length=degree+1 := by
  rw [retained_at csharp p degree base count i within]
  exact current_length csharp p degree base i

theorem retained_canonical (csharp : Bool) (p degree : Nat) (large : 1<p) (base : List Int) (count i : Nat) (within : i ≤ count) :
    SEAKernelNormalizeWork.Canonical p ((run csharp p degree base count).state.retained i) := by
  rw [retained_at csharp p degree base count i within]
  exact current_canonical csharp p degree large base i

end Cryptopals.SEAKernelPowerPrograms
