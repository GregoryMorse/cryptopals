import SEASeriesDivisionWork

set_option autoImplicit false

/-! The eager denominator-validation prelude, before any series allocation.
Every attempted zero-numerator division is paid, including the first
nonunit rejection. No favorable primality or successful validation premise
is used for the complete bound. -/
namespace Cryptopals.SEASeriesDenominatorValidation

open SEASeriesReductionWork SEASeriesDivisionWork

structure Report where
  failure : Option Nat
  work : Nat
  checks : Nat

def run (context : Context) : List Nat → Report
  | [] => ⟨none,1,0⟩
  | divisor::rest =>
      if SEASeriesDivisionWork.compute context 0 divisor=some 0 then
        let later := run context rest
        ⟨later.failure,SEASeriesDivisionWork.cost context 0 divisor+4+later.work,later.checks+1⟩
      else ⟨some divisor,SEASeriesDivisionWork.cost context 0 divisor+4,1⟩

def validate (context : Context) (count : Nat) : Report := run context (List.range' 1 count)

def budget (context : Context) (count divisorBits : Nat) : Nat :=
  count*(SEASeriesDivisionWork.budget context 0 divisorBits+4)+1

theorem accepted_iff (context : Context) (divisors : List Nat) :
    (run context divisors).failure=none ↔ ∀ divisor∈divisors, ValidDenominator context divisor := by
  induction divisors with
  | nil => simp [run]
  | cons divisor rest ih =>
      by_cases good : ValidDenominator context divisor
      · have accepted := (zero_accepted_iff context divisor).mpr good
        simp [run,accepted,ih,good]
      · have rejected := mt (zero_accepted_iff context divisor).mp good
        simp [run,rejected,good]

theorem checks_bound (context : Context) (divisors : List Nat) :
    (run context divisors).checks ≤ divisors.length := by
  induction divisors with
  | nil => simp only [run,List.length_nil,le_refl]
  | cons divisor rest ih =>
      simp only [run,List.length_cons]
      split <;> dsimp only <;> omega

theorem accepted_checks (context : Context) (divisors : List Nat)
    (accepted : (run context divisors).failure=none) : (run context divisors).checks=divisors.length := by
  have all := (accepted_iff context divisors).mp accepted
  induction divisors with
  | nil => rfl
  | cons divisor rest ih =>
      have first := (zero_accepted_iff context divisor).mpr (all divisor List.mem_cons_self)
      have tail := (accepted_iff context rest).mpr (fun d member => all d (List.mem_cons_of_mem divisor member))
      have later := ih tail (fun d member => all d (List.mem_cons_of_mem divisor member))
      simp only [run,first,ite_true,List.length_cons]
      omega

theorem complete_cost (context : Context) (divisors : List Nat) (divisorBits : Nat)
    (bounded : ∀ divisor∈divisors, 0< divisor ∧ divisor.size≤ divisorBits) :
    (run context divisors).work ≤ budget context divisors.length divisorBits := by
  induction divisors with
  | nil => simp only [run,budget,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons divisor rest ih =>
      have firstBounds := bounded divisor List.mem_cons_self
      have first := SEASeriesDivisionWork.complete_cost context 0 divisor 0 divisorBits firstBounds.1 (by simp) firstBounds.2
      have later := ih (fun d member => bounded d (List.mem_cons_of_mem divisor member))
      simp only [run,budget,List.length_cons] at *
      split <;> dsimp only <;> nlinarith

theorem first_failure (context : Context) (divisors : List Nat) (bad : Nat) :
    (run context divisors).failure=some bad →
    ∃ before after, divisors=before++bad::after ∧
      (∀ divisor∈before,ValidDenominator context divisor) ∧ ¬ValidDenominator context bad ∧
      (run context divisors).checks=before.length+1 := by
  induction divisors with
  | nil => intro impossible; cases impossible
  | cons divisor rest ih =>
      intro failed
      by_cases accepted : SEASeriesDivisionWork.compute context 0 divisor=some 0
      · have later : (run context rest).failure=some bad := by simpa only [run,accepted,ite_true] using failed
        obtain ⟨before,after,decomposition,previouslyValid,nonunit,count⟩ := ih later
        refine ⟨divisor::before,after,?_,?_,nonunit,?_⟩
        · simp only [List.cons_append,decomposition]
        · intro d member
          rcases List.mem_cons.mp member with same | previous
          · subst d; exact (zero_accepted_iff context divisor).mp accepted
          · exact previouslyValid d previous
        · simp only [run,accepted,ite_true,List.length_cons]
          omega
      · have same : divisor=bad := by simpa only [run,accepted,ite_false,Option.some.injEq] using failed
        subst bad
        refine ⟨[],rest,rfl,?_,mt (zero_accepted_iff context divisor).mpr accepted,?_⟩
        · intro d impossible; cases impossible
        · simp only [run,accepted,ite_false,List.length_nil,Nat.zero_add]

theorem range_member (count divisor : Nat) :
    divisor∈List.range' 1 count ↔ 0< divisor ∧ divisor≤ count := by
  rw [List.mem_range']
  constructor
  · rintro ⟨i,inside,same⟩; omega
  · rintro ⟨positive,within⟩
    exact ⟨divisor-1,by omega,by omega⟩

theorem validation_accepted_iff (context : Context) (count : Nat) :
    (validate context count).failure=none ↔
      ∀ divisor,0< divisor → divisor≤ count → ValidDenominator context divisor := by
  rw [validate,accepted_iff]
  constructor
  · intro all divisor positive within
    exact all divisor ((range_member count divisor).mpr ⟨positive,within⟩)
  · intro all divisor member
    obtain ⟨positive,within⟩ := (range_member count divisor).mp member
    exact all divisor positive within

theorem validation_complete_cost (context : Context) (count : Nat) :
    (validate context count).work ≤ budget context count count.size := by
  have bounded : ∀ divisor∈List.range' 1 count,0< divisor ∧ divisor.size≤ count.size := by
    intro divisor member
    obtain ⟨positive,within⟩ := (range_member count divisor).mp member
    exact ⟨positive,Nat.size_le_size within⟩
  simpa only [validate,List.length_range'] using complete_cost context (List.range' 1 count) count.size bounded

theorem validation_checks_bound (context : Context) (count : Nat) : (validate context count).checks≤ count := by
  simpa only [validate,List.length_range'] using checks_bound context (List.range' 1 count)

theorem integer_validation (context : Context) (count : Nat) (integer : context.modulus=none) :
    (validate context count).failure=none := by
  apply (validation_accepted_iff context count).mpr
  intro divisor _ _
  simp only [ValidDenominator,integer]

theorem prime_validation (context : Context) (count p : Nat) (modular : context.modulus=some p)
    (prime : Nat.Prime p) (within : count< p) : (validate context count).failure=none := by
  apply (validation_accepted_iff context count).mpr
  intro divisor positive bound
  simp only [ValidDenominator,modular]
  apply Nat.Coprime.symm
  apply prime.coprime_iff_not_dvd.mpr
  intro divides
  have := Nat.le_of_dvd positive divides
  omega

theorem validation_failed_range (context : Context) (count bad : Nat)
    (failed : (validate context count).failure=some bad) :
    0< bad ∧ bad≤ count ∧ ¬ValidDenominator context bad := by
  obtain ⟨before,after,decomposition,_,nonunit,_⟩ := first_failure context (List.range' 1 count) bad failed
  have member : bad∈List.range' 1 count := by rw [decomposition]; simp
  exact ⟨((range_member count bad).mp member).1,((range_member count bad).mp member).2,nonunit⟩

end Cryptopals.SEASeriesDenominatorValidation
