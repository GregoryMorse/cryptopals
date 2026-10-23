import SEATonelliSource59

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! The source's repeated halving and bounded consecutive nonresidue scan.
The only exhaustion outcome is the explicitly bounded nonresidue search;
every returned candidate satisfies the exact Euler nonresidue law. -/
namespace Cryptopals.SEATonelliParameters59

def splitTwos (n : Nat) : Nat × Nat :=
  if zero : n=0 then (0,0)
  else if n%2=0 then
    let result := splitTwos (n/2)
    (result.1,result.2+1)
  else (n,0)
termination_by n
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem split_twos_spec (n : Nat) (positive : 0 < n) :
    n=(splitTwos n).1*2^(splitTwos n).2 ∧
      (splitTwos n).1%2=1 ∧ 0 < (splitTwos n).1 := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    have nonzero : n≠0 := by omega
    by_cases even : n%2=0
    · have smaller : n/2 < n := Nat.div_lt_self positive (by decide)
      obtain ⟨product,odd,nonzeroOdd⟩ := ih (n/2) smaller (by omega)
      rw [splitTwos,dite_eq_right nonzero,ite_eq_left even]
      dsimp only
      refine ⟨?_,odd,nonzeroOdd⟩
      rw [pow_succ,← Nat.mul_assoc,← product]
      omega
    · rw [splitTwos,dite_eq_right nonzero,ite_eq_right even]
      simp only [pow_zero,mul_one]
      exact ⟨trivial,by omega,positive⟩

theorem split_twos_even_positive (n : Nat) (positive : 0 < n) (even : n%2=0) :
    0 < (splitTwos n).2 := by
  rw [splitTwos,dite_eq_right (by omega : n≠0),ite_eq_left even]
  exact Nat.zero_lt_succ _

def nonresidueScan (p : Nat) [Fact (Nat.Prime p)] : Nat → Nat → Option Nat
  | 0, _ => none
  | budget+1, candidate =>
      if candidate < p then
        if (candidate:ZMod p)^((p-1)/2) = -1 then some candidate
        else nonresidueScan p budget (candidate+1)
      else none

theorem nonresidue_scan_some (p : Nat) [Fact (Nat.Prime p)]
    (budget start candidate : Nat) (returned : nonresidueScan p budget start=some candidate) :
    start ≤ candidate ∧ candidate < start+budget ∧ candidate < p ∧
      (candidate:ZMod p)^((p-1)/2) = -1 := by
  induction budget generalizing start with
  | zero => simp [nonresidueScan] at returned
  | succ budget ih =>
    by_cases within : start < p
    · by_cases nonresidue : (start:ZMod p)^((p-1)/2) = -1
      · have equal : start=candidate := Option.some.inj (by
          simpa only [nonresidueScan,ite_eq_left within,ite_eq_left nonresidue] using returned)
        subst candidate
        exact ⟨le_rfl,by omega,within,nonresidue⟩
      · have recursive : nonresidueScan p budget (start+1)=some candidate := by
          simpa only [nonresidueScan,ite_eq_left within,ite_eq_right nonresidue] using returned
        obtain ⟨lower,upper,under,euler⟩ := ih (start+1) recursive
        exact ⟨by omega,by omega,under,euler⟩
    · simp only [nonresidueScan,ite_eq_right within] at returned
      contradiction

theorem nonresidue_scan_exists (p : Nat) [Fact (Nat.Prime p)] (budget start : Nat)
    (available : ∃ candidate, start ≤ candidate ∧ candidate < start+budget ∧ candidate < p ∧
      (candidate:ZMod p)^((p-1)/2) = -1) :
    ∃ candidate, nonresidueScan p budget start=some candidate := by
  induction budget generalizing start with
  | zero => obtain ⟨candidate,lower,upper,_,_⟩ := available; omega
  | succ budget ih =>
    obtain ⟨candidate,lower,upper,under,euler⟩ := available
    have within : start < p := by omega
    by_cases nonresidue : (start:ZMod p)^((p-1)/2) = -1
    · exact ⟨start,by rw [nonresidueScan,ite_eq_left within,ite_eq_left nonresidue]⟩
    · have different : candidate≠start := by intro equal; subst candidate; exact nonresidue euler
      obtain ⟨result,returned⟩ := ih (start+1) ⟨candidate,by omega,by omega,under,euler⟩
      exact ⟨result,by rw [nonresidueScan,ite_eq_left within,ite_eq_right nonresidue,returned]⟩

theorem nonresidue_scan_none_iff (p : Nat) [Fact (Nat.Prime p)] (budget start : Nat) :
    nonresidueScan p budget start=none ↔
      ¬∃ candidate, start ≤ candidate ∧ candidate < start+budget ∧ candidate < p ∧
        (candidate:ZMod p)^((p-1)/2) = -1 := by
  constructor
  · intro none available
    obtain ⟨candidate,returned⟩ := nonresidue_scan_exists p budget start available
    rw [none] at returned
    contradiction
  · intro unavailable
    cases returned : nonresidueScan p budget start with
    | none => rfl
    | some candidate => exact False.elim (unavailable ⟨candidate,nonresidue_scan_some p budget start candidate returned⟩)

end Cryptopals.SEATonelliParameters59
