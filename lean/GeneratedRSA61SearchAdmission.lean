import GeneratedRSA61Search

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000

/-! Executable arithmetic admission for a smooth-predecessor candidate.
Each finite search scans its generated small-prime band, not a literal
preselected large prime. -/
namespace Cryptopals.GeneratedRSA61SearchAdmission

open GeneratedRSA61Search
open ConcreteDuplicateRSA61Inputs (signature message)
open ModularArithmetic

def factorList (base : List Nat) (pair : Nat × Nat) : List Nat :=
  2 :: base ++ [pair.1, pair.2]

def admitted (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) : Bool :=
  let factors := factorList base pair
  let n := candidate base pair
  decide (2 ^ 127 ≤ n ∧ n < 2 ^ 128) &&
  decide (pair.1 ∉ base ∧ pair.2 ∉ base) &&
  PracticalLucasAdmission61.validLucas n lucasWitness factors &&
  decide (powMod signature (n - 1) n = 1) &&
  decide (powMod message (n - 1) n = 1) &&
  factors.all (fun factor => decide (powMod signature ((n - 1) / factor) n ≠ 1)) &&
  factors.all (fun factor => decide (powMod message ((n - 1) / factor) n ≠ 1)) &&
  decide (powMod signature 3 n ≠ message % n)

theorem witnessP_admitted : admitted baseP witnessP 5 = true := by
  decide +kernel

def firstP : Option (Nat × Nat) :=
  (pairScan poolP).find? (fun pair => admitted baseP pair 5)

theorem firstP_isSome : firstP.isSome = true := by
  apply List.find?_isSome.mpr
  exact ⟨witnessP, witnessP_in_scan, witnessP_admitted⟩

theorem witnessQ_admitted : admitted baseQ witnessQ 2 = true := by
  decide +kernel

def firstQ : Option (Nat × Nat) :=
  (pairScan poolQ).find? (fun pair => admitted baseQ pair 2)

theorem firstQ_isSome : firstQ.isSome = true := by
  apply List.find?_isSome.mpr
  exact ⟨witnessQ, witnessQ_in_scan, witnessQ_admitted⟩

theorem firstP_sound (pair : Nat × Nat)
    (found : firstP = some pair) : admitted baseP pair 5 = true := by
  exact (List.find?_some (p := fun proposed : Nat × Nat => admitted baseP proposed 5)
    (a := pair) (l := pairScan poolP)) (by simpa only [firstP] using found)

theorem firstQ_sound (pair : Nat × Nat)
    (found : firstQ = some pair) : admitted baseQ pair 2 = true := by
  exact (List.find?_some (p := fun proposed : Nat × Nat => admitted baseQ proposed 2)
    (a := pair) (l := pairScan poolQ)) (by simpa only [firstQ] using found)

theorem both_searches_total :
    (∃ pair, firstP = some pair ∧ admitted baseP pair 5 = true) ∧
    (∃ pair, firstQ = some pair ∧ admitted baseQ pair 2 = true) := by
  constructor
  · obtain ⟨pair, found⟩ := Option.isSome_iff_exists.mp firstP_isSome
    exact ⟨pair, found, firstP_sound pair found⟩
  · obtain ⟨pair, found⟩ := Option.isSome_iff_exists.mp firstQ_isSome
    exact ⟨pair, found, firstQ_sound pair found⟩

theorem admitted_prime (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) (accepted : admitted base pair lucasWitness = true) :
    (candidate base pair).Prime := by
  simp only [admitted, Bool.and_eq_true, decide_eq_true_eq] at accepted
  rcases accepted.1 with ⟨⟨⟨⟨⟨⟨_, _⟩, valid⟩, _⟩, _⟩, _⟩, _⟩
  exact PracticalLucasAdmission61.valid_lucas_prime
    (candidate base pair) lucasWitness (factorList base pair) valid

theorem admitted_excludes_old_exponent (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) (accepted : admitted base pair lucasWitness = true) :
    powMod signature 3 (candidate base pair) ≠
      message % candidate base pair := by
  simp only [admitted, Bool.and_eq_true, decide_eq_true_eq] at accepted
  exact accepted.2

end Cryptopals.GeneratedRSA61SearchAdmission
