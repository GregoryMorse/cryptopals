import SEATonelliParameters59
import Mathlib.NumberTheory.LegendreSymbol.Basic

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! Algorithmic prime-field correspondence for square_root_manual and its
C# counterpart: zero, Euler rejection, the 3 mod 4 shortcut, bounded
nonresidue search, Tonelli updates, and min(root,p-root). No successful
square-root execution is assumed by the completion theorem. -/
namespace Cryptopals.SEAManualSquareRoot59

open SEATonelliStep59 SEATonelliLoop59 SEATonelliSource59 SEATonelliParameters59

def tonelliState (p : Nat) [Fact (Nat.Prime p)] (value : ZMod p) (candidate : Nat) : State (ZMod p) :=
  initial value (candidate:ZMod p) (splitTwos (p-1)).1 (splitTwos (p-1)).2

def manualRoot (p : Nat) [Fact (Nat.Prime p)] (budget : Nat) (value : ZMod p) :
    Except Unit (Option Nat) :=
  if p=2 then .ok (some value.val)
  else if value=0 then .ok (some 0)
  else if value^((p-1)/2)≠1 then .ok none
  else if p%4=3 then .ok (some (canonicalRoot p (value^((p+1)/4))))
  else match nonresidueScan p budget 2 with
    | none => .error ()
    | some candidate => match run (tonelliState p value candidate) with
      | none => .error ()
      | some result => .ok (some (canonicalRoot p result.1))

theorem tonelli_state_complete (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (value : ZMod p) (candidate : Nat)
    (euler : value^((p-1)/2)=1) (nonresidue : (candidate:ZMod p)^((p-1)/2) = -1) :
    ∃ root updates, run (tonelliState p value candidate)=some (root,updates) ∧
      root^2=value ∧ updates < (splitTwos (p-1)).2 := by
  have odd : p%2=1 := by
    obtain ⟨k,form⟩ := (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
    omega
  obtain ⟨factorization,oddPart,_⟩ := split_twos_spec (p-1) (by omega)
  exact initialized_run_complete value (candidate:ZMod p) p _ _
    (split_twos_even_positive (p-1) (by omega) (by omega)) oddPart factorization euler nonresidue

theorem tonelli_returned_square (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (value : ZMod p) (candidate : Nat)
    (euler : value^((p-1)/2)=1) (nonresidue : (candidate:ZMod p)^((p-1)/2) = -1)
    (root : ZMod p) (updates : Nat)
    (returned : run (tonelliState p value candidate)=some (root,updates)) : root^2=value := by
  obtain ⟨actual,count,completed,square,_⟩ := tonelli_state_complete p large value candidate euler nonresidue
  have same : (actual,count)=(root,updates) := Option.some.inj (completed.symm.trans returned)
  have rootEq : actual=root := congrArg Prod.fst same
  rw [← rootEq]
  exact square

theorem manual_root_sound (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (budget : Nat) (value : ZMod p) (root : Nat)
    (returned : manualRoot p budget value=.ok (some root)) : (root:ZMod p)^2=value ∧ root < p := by
  have notTwo : p≠2 := by omega
  rw [manualRoot,ite_eq_right notTwo] at returned
  by_cases zero : value=0
  · rw [ite_eq_left zero] at returned
    have equal : root=0 := (Option.some.inj (Except.ok.inj returned)).symm
    subst root
    exact ⟨by simp [zero],by omega⟩
  · rw [ite_eq_right zero] at returned
    by_cases euler : value^((p-1)/2)=1
    · rw [ite_eq_right (not_not.mpr euler)] at returned
      by_cases shortcut : p%4=3
      · rw [ite_eq_left shortcut] at returned
        have equal := Option.some.inj (Except.ok.inj returned)
        subst root
        exact ⟨canonical_root_square p _ value (shortcut_square value p shortcut euler),canonical_root_range p _⟩
      · rw [ite_eq_right shortcut] at returned
        cases found : nonresidueScan p budget 2 with
        | none => simp only [found] at returned; contradiction
        | some candidate =>
          rw [found] at returned
          dsimp only at returned
          have nonresidue := (nonresidue_scan_some p budget 2 candidate found).2.2.2
          cases completed : run (tonelliState p value candidate) with
          | none => simp only [completed] at returned; contradiction
          | some result =>
            rcases result with ⟨r,updates⟩
            rw [completed] at returned
            have equal := Option.some.inj (Except.ok.inj returned)
            subst root
            exact ⟨canonical_root_square p _ value (tonelli_returned_square p large value candidate
              euler nonresidue r updates completed),canonical_root_range p _⟩
    · rw [ite_eq_left euler] at returned
      cases Except.ok.inj returned

theorem manual_square_completes (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (budget : Nat) (value : ZMod p) (square : IsSquare value)
    (available : p%4≠3 → ∃ candidate, nonresidueScan p budget 2=some candidate) :
    ∃ root, manualRoot p budget value=.ok (some root) ∧ (root:ZMod p)^2=value ∧ root < p := by
  have notTwo : p≠2 := by omega
  by_cases zero : value=0
  · refine ⟨0,?_,by simp [zero],by omega⟩
    rw [manualRoot,ite_eq_right notTwo,ite_eq_left zero]
  · have odd : p%2=1 := by
      obtain ⟨k,form⟩ := (Fact.out : Nat.Prime p).odd_of_ne_two notTwo
      omega
    have euler := square_euler p odd value zero square
    by_cases shortcut : p%4=3
    · refine ⟨canonicalRoot p (value^((p+1)/4)),?_,?_⟩
      · rw [manualRoot,ite_eq_right notTwo,ite_eq_right zero,
          ite_eq_right (not_not.mpr euler),ite_eq_left shortcut]
      · exact ⟨canonical_root_square p _ value (shortcut_square value p shortcut euler),canonical_root_range p _⟩
    · obtain ⟨candidate,found⟩ := available shortcut
      have nonresidue := (nonresidue_scan_some p budget 2 candidate found).2.2.2
      obtain ⟨root,updates,completed,verified,_⟩ := tonelli_state_complete p large value candidate euler nonresidue
      refine ⟨canonicalRoot p root,?_,canonical_root_square p root value verified,canonical_root_range p root⟩
      rw [manualRoot,ite_eq_right notTwo,ite_eq_right zero,ite_eq_right (not_not.mpr euler),
        ite_eq_right shortcut,found]
      simp only [completed]

theorem manual_nonsquare_rejected (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (budget : Nat) (value : ZMod p) (nonsquare : ¬IsSquare value) :
    manualRoot p budget value=.ok none := by
  have nonzero : value≠0 := by intro zero; apply nonsquare; rw [zero]; exact IsSquare.zero
  have odd : p%2=1 := by
    obtain ⟨k,form⟩ := (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
    omega
  have euler : value^((p-1)/2)≠1 := by
    have criterion := ZMod.euler_criterion p nonzero
    rw [show p/2=(p-1)/2 by omega] at criterion
    exact fun passes => nonsquare (criterion.mpr passes)
  rw [manualRoot,ite_eq_right (by omega : p≠2),ite_eq_right nonzero,ite_eq_left euler]

theorem slow_error_iff_nonresidue_exhausted (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (budget : Nat) (value : ZMod p) (nonzero : value≠0)
    (euler : value^((p-1)/2)=1) (slow : p%4≠3) :
    manualRoot p budget value=.error () ↔ nonresidueScan p budget 2=none := by
  rw [manualRoot,ite_eq_right (by omega : p≠2),ite_eq_right nonzero,
    ite_eq_right (not_not.mpr euler),ite_eq_right slow]
  cases found : nonresidueScan p budget 2 with
  | none => simp only
  | some candidate =>
    have nonresidue := (nonresidue_scan_some p budget 2 candidate found).2.2.2
    obtain ⟨root,updates,completed,_,_⟩ := tonelli_state_complete p large value candidate euler nonresidue
    simp only [completed]
    simp

theorem manual_none_iff_nonsquare (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (budget : Nat) (value : ZMod p) : manualRoot p budget value=.ok none ↔ ¬IsSquare value := by
  constructor
  · intro returned square
    have notTwo : p≠2 := by omega
    by_cases zero : value=0
    · rw [manualRoot,ite_eq_right notTwo,ite_eq_left zero] at returned
      cases Except.ok.inj returned
    · have odd : p%2=1 := by
        obtain ⟨k,form⟩ := (Fact.out : Nat.Prime p).odd_of_ne_two notTwo
        omega
      have euler := square_euler p odd value zero square
      by_cases shortcut : p%4=3
      · rw [manualRoot,ite_eq_right notTwo,ite_eq_right zero,
          ite_eq_right (not_not.mpr euler),ite_eq_left shortcut] at returned
        cases Except.ok.inj returned
      · cases found : nonresidueScan p budget 2 with
        | none =>
          have failed := (slow_error_iff_nonresidue_exhausted p large budget value zero euler shortcut).mpr found
          rw [returned] at failed
          cases failed
        | some candidate =>
          obtain ⟨root,completed,_,_⟩ := manual_square_completes p large budget value square
            (fun _ => ⟨candidate,found⟩)
          rw [returned] at completed
          cases Except.ok.inj completed
  · exact manual_nonsquare_rejected p large budget value

theorem manual_root_two (budget : Nat) (value : ZMod 2) :
    manualRoot 2 budget value=.ok (some value.val) ∧ (value.val:ZMod 2)^2=value ∧ value.val < 2 := by
  refine ⟨by rw [manualRoot,ite_eq_left rfl],?_,ZMod.val_lt value⟩
  rw [ZMod.natCast_zmod_val]
  exact ZMod.pow_card value

end Cryptopals.SEAManualSquareRoot59
