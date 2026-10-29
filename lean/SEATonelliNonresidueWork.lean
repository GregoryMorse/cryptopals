import SEATonelliSearchWork

set_option autoImplicit false

/-! The bounded consecutive nonresidue scan, including every failed test,
both exhaustion controls and the final comparison. The allowance is
derived from the original limit, never from a supplied successful scan. -/
namespace Cryptopals.SEATonelliNonresidueWork

open SchoofCrtStepWork SEAModularRootPowerWork SEATonelliHalvingWork

structure Report where
  value : Option Nat
  work : Nat
  attempts : Nat

def guardCost (p limit candidate attempted : Nat) : Nat :=
  charge candidate p + charge attempted limit + charge attempted 1 + charge candidate 1 + 6

def guardBudget (p : Nat) : Nat := 4*controlUnit p+6

def scan (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (limit : Nat) : Nat → Nat → Nat → Report
  | 0, candidate, attempted => ⟨none,guardCost p limit candidate attempted,0⟩
  | remaining+1, candidate, attempted =>
      if candidate < p then
        let tested := legendreCost csharp p (candidate : ZMod p)
        if (candidate : ZMod p)^(eulerExponent p) = -1 then
          ⟨some candidate,guardCost p limit candidate attempted+tested,1⟩
        else
          let later := scan csharp p limit remaining (candidate+1) (attempted+1)
          ⟨later.value,guardCost p limit candidate attempted+tested+later.work,later.attempts+1⟩
      else ⟨none,guardCost p limit candidate attempted,0⟩

theorem scan_erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (limit remaining candidate attempted : Nat) :
    (scan csharp p limit remaining candidate attempted).value=
      SEATonelliParameters59.nonresidueScan p remaining candidate := by
  induction remaining generalizing candidate attempted with
  | zero => rfl
  | succ remaining ih =>
    rw [scan,SEATonelliParameters59.nonresidueScan]
    split
    · dsimp only
      unfold eulerExponent
      split
      · rfl
      · exact ih (candidate+1) (attempted+1)
    · rfl

theorem attempts_bounded (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (limit remaining candidate attempted : Nat) :
    (scan csharp p limit remaining candidate attempted).attempts ≤ remaining := by
  induction remaining generalizing candidate attempted with
  | zero => exact Nat.zero_le _
  | succ remaining ih =>
    rw [scan]
    split
    · split
      · change 1 ≤ remaining+1; omega
      · dsimp only
        have later := ih (candidate+1) (attempted+1)
        omega
    · exact Nat.zero_le _

theorem guard_cost (p : Nat) [Fact (Nat.Prime p)] (limit candidate attempted : Nat)
    (hl : limit ≤ p.size) (hc : candidate ≤ p) (ha : attempted ≤ limit) :
    guardCost p limit candidate attempted ≤ guardBudget p := by
  have hp : (p : Int).natAbs.size ≤ p.size := by simp
  have hcb : (candidate : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using Nat.size_le_size hc
  have hlb : (limit : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using (size_le_value limit).trans hl
  have hab : (attempted : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using (size_le_value attempted).trans (ha.trans hl)
  have h1 : (1 : Int).natAbs.size ≤ p.size := by change 1 ≤ p.size; have := modulus_bits p; omega
  have a := charge_bound candidate p p.size hcb hp
  have b := charge_bound attempted limit p.size hab hlb
  have c := charge_bound attempted 1 p.size hab h1
  have d := charge_bound candidate 1 p.size hcb h1
  unfold guardCost guardBudget controlUnit
  omega

def budget (_csharp : Bool) (p limit : Nat) : Nat :=
  (limit+1)*guardBudget p+limit*legendreBudget p

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (limit remaining candidate attempted : Nat) (hl : limit ≤ p.size)
    (hc : candidate ≤ p) (fits : attempted+remaining ≤ limit) :
    (scan csharp p limit remaining candidate attempted).work ≤
      (remaining+1)*guardBudget p+remaining*legendreBudget p := by
  induction remaining generalizing candidate attempted with
  | zero =>
    have controls := guard_cost p limit candidate attempted hl hc (by omega)
    simpa only [scan,Nat.zero_add,Nat.one_mul,Nat.zero_mul,Nat.add_zero] using controls
  | succ remaining ih =>
    have controls := guard_cost p limit candidate attempted hl hc (by omega)
    rw [scan]
    split
    next within =>
      have arithmetic := legendre_complete_cost csharp p (candidate : ZMod p)
      split
      · change guardCost p limit candidate attempted+legendreCost csharp p (candidate : ZMod p) ≤ _
        have guards := Nat.le_mul_of_pos_left (guardBudget p) (by omega : 0 < remaining+1+1)
        have powers := Nat.le_mul_of_pos_left (legendreBudget p) (by omega : 0 < remaining+1)
        omega
      · dsimp only
        have later := ih (candidate+1) (attempted+1) (by omega) (by omega)
        simp only [Nat.add_mul,Nat.one_mul] at later ⊢
        omega
    · change guardCost p limit candidate attempted ≤ _
      have guards := Nat.le_mul_of_pos_left (guardBudget p) (by omega : 0 < remaining+1+1)
      omega

theorem initial_scan_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (limit : Nat)
    (bounded : limit ≤ p.size) :
    (scan csharp p limit limit 2 0).work ≤ budget csharp p limit :=
  complete_cost csharp p limit limit 2 0 bounded (Fact.out : Nat.Prime p).two_le (by omega)

theorem returned_nonresidue (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (limit start candidate : Nat)
    (returned : (scan csharp p limit limit start 0).value=some candidate) :
    start ≤ candidate ∧ candidate < start+limit ∧ candidate < p ∧
      (candidate : ZMod p)^((p-1)/2) = -1 := by
  rw [scan_erasure] at returned
  exact SEATonelliParameters59.nonresidue_scan_some p limit start candidate returned

theorem exhausted_iff_unavailable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (limit start : Nat) :
    (scan csharp p limit limit start 0).value=none ↔
      ¬∃ candidate, start ≤ candidate ∧ candidate < start+limit ∧ candidate < p ∧
        (candidate : ZMod p)^((p-1)/2) = -1 := by
  rw [scan_erasure]
  exact SEATonelliParameters59.nonresidue_scan_none_iff p limit start

end Cryptopals.SEATonelliNonresidueWork
