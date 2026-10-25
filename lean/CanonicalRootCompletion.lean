import SEAManualSquareRoot59
import Fault66CanonicalRoot

set_option autoImplicit false

/-! Discharge the complete nonresidue scan and totality obligation for
canonical modular square roots. Reuse the proved manual Tonelli updates;
no successful nonresidue or square-root computation is a premise. -/
namespace Cryptopals.CanonicalRootCompletion

open Cryptopals.SEATonelliParameters59
open Cryptopals.SEATonelliSource59
open Cryptopals.SEAManualSquareRoot59

theorem nonresidue_exists (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) :
    ∃ candidate : Nat, 2 ≤ candidate ∧ candidate < p ∧
      (candidate : ZMod p) ^ ((p - 1) / 2) = -1 := by
  obtain ⟨value, nonsquare⟩ := FiniteField.exists_nonsquare (F := ZMod p)
    (by rw [ZMod.ringChar_zmod_n]; omega)
  have nonzero : value ≠ 0 := by intro zero; exact nonsquare (zero ▸ IsSquare.zero)
  have notOne : value ≠ 1 := by intro one; exact nonsquare (one ▸ IsSquare.one)
  have lower : 2 ≤ value.val := by
    have zeroVal : value.val ≠ 0 := by intro zero; apply nonzero; rw [← ZMod.natCast_zmod_val value, zero, Nat.cast_zero]
    have oneVal : value.val ≠ 1 := by intro one; apply notOne; rw [← ZMod.natCast_zmod_val value, one, Nat.cast_one]
    omega
  have odd : p % 2 = 1 := by
    obtain ⟨index, form⟩ := (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
    omega
  have euler : value ^ (p / 2) = -1 := by
    rcases ZMod.pow_div_two_eq_neg_one_or_one p nonzero with square | nonresidue
    · exact (nonsquare ((ZMod.euler_criterion p nonzero).2 square)).elim
    · exact nonresidue
  refine ⟨value.val, lower, ZMod.val_lt value, ?_⟩
  rw [ZMod.natCast_zmod_val, show (p - 1) / 2 = p / 2 by omega]
  exact euler

theorem full_nonresidue_scan (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) :
    ∃ candidate, nonresidueScan p (p - 2) 2 = some candidate := by
  obtain ⟨candidate, lower, upper, euler⟩ := nonresidue_exists p large
  exact nonresidue_scan_exists p (p - 2) 2 ⟨candidate, lower, by omega, upper, euler⟩

theorem manual_square_total (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (value : ZMod p) (square : IsSquare value) :
    ∃ root, manualRoot p (p - 2) value = .ok (some root) ∧ (root : ZMod p) ^ 2 = value ∧ root < p :=
  manual_square_completes p large (p - 2) value square (fun _ => full_nonresidue_scan p large)

theorem manual_total (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (value : ZMod p) :
    ∃ result, manualRoot p (p - 2) value = .ok result := by
  by_cases square : IsSquare value
  · obtain ⟨root, found, _, _⟩ := manual_square_total p large value square
    exact ⟨some root, found⟩
  · exact ⟨none, manual_nonsquare_rejected p large (p - 2) value square⟩

theorem manual_ne_error (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (value : ZMod p) :
    manualRoot p (p - 2) value ≠ .error () := by
  obtain ⟨result, found⟩ := manual_total p large value
  rw [found]
  intro impossible
  cases impossible

theorem manual_none_exact (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (value : ZMod p) :
    manualRoot p (p - 2) value = .ok none ↔ ¬IsSquare value := manual_none_iff_nonsquare p large (p - 2) value

theorem canonical_numeric (p : Nat) [Fact (Nat.Prime p)] (root : ZMod p) :
    canonicalRoot p root ≤ p - canonicalRoot p root := by
  have bounded := (ZMod.val_lt root).le
  by_cases smaller : root.val ≤ p - root.val
  · rw [canonicalRoot, min_eq_left smaller]
    exact smaller
  · rw [canonicalRoot, min_eq_right (by omega)]
    omega

theorem manual_canonical (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (budget : Nat) (value : ZMod p) (root : Nat)
    (found : manualRoot p budget value = .ok (some root)) : root ≤ p - root := by
  rw [manualRoot, ite_eq_right (by omega : p ≠ 2)] at found
  by_cases zero : value = 0
  · rw [ite_eq_left zero] at found
    have same : root = 0 := (Option.some.inj (Except.ok.inj found)).symm
    rw [same]
    omega
  · rw [ite_eq_right zero] at found
    by_cases euler : value ^ ((p - 1) / 2) = 1
    · rw [ite_eq_right (not_not.mpr euler)] at found
      by_cases shortcut : p % 4 = 3
      · rw [ite_eq_left shortcut] at found
        have same := Option.some.inj (Except.ok.inj found)
        exact same ▸ canonical_numeric p _
      · rw [ite_eq_right shortcut] at found
        cases foundCandidate : nonresidueScan p budget 2 with
        | none => rw [foundCandidate] at found; contradiction
        | some candidate =>
            rw [foundCandidate] at found
            dsimp only at found
            cases completed : Cryptopals.SEATonelliLoop59.run (tonelliState p value candidate) with
            | none => rw [completed] at found; contradiction
            | some result =>
                rw [completed] at found
                have same := Option.some.inj (Except.ok.inj found)
                exact same ▸ canonical_numeric p _
    · rw [ite_eq_left euler] at found
      cases Except.ok.inj found

end Cryptopals.CanonicalRootCompletion
