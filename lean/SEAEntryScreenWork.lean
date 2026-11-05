import SEAFieldScalarWork

set_option autoImplicit false
set_option Elab.async false

/-! The field predicate's two actual small-number passes: membership,
then (after the lower guard) trial remainders. Both stop on their first
hit. The fixed list is data from the hosts, not a table of curve orders. -/
namespace Cryptopals.SEAEntryScreenWork

open SchoofCrtStepWork

def small : List Nat := [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]

structure Test where
  found : Bool
  work : Nat

def test (division : Bool) (n divisor : Nat) : Test :=
  if division then ⟨n % divisor == 0, charge n divisor + charge (n % divisor : Nat) 0 + 4⟩
  else ⟨n == divisor, charge n divisor + 2⟩

structure Scan where
  found : Bool
  tests : Nat
  work : Nat

def scan (division : Bool) (n : Nat) : List Nat → Scan
  | [] => ⟨false, 0, 1⟩
  | divisor :: rest =>
      let first := test division n divisor
      if first.found then ⟨true, 1, first.work + 1⟩ else
        let later := scan division n rest
        ⟨later.found, later.tests + 1, first.work + later.work + 2⟩

def unitBudget (n : Nat) : Nat := 2 * (2 * (n.size + 6) + 1)^2 + 6

theorem small_bits : ∀ divisor ∈ small, divisor.size ≤ 6 := by
  intro divisor member
  simp only [small, List.mem_cons, List.not_mem_nil, or_false] at member
  apply Nat.size_le.mpr
  change divisor < 64
  omega

theorem test_cost (division : Bool) (n divisor : Nat) (within : divisor.size ≤ 6) :
    (test division n divisor).work + 2 ≤ unitBudget n := by
  have compared := charge_bound n divisor (n.size + 6)
    (by simp only [Int.natAbs_natCast]; omega)
    (by simp only [Int.natAbs_natCast]; omega)
  have remainderBits := Nat.size_le_size (Nat.mod_le n divisor)
  have remainder := charge_bound (n % divisor : Nat) 0 (n.size + 6)
    (by simp only [Int.natAbs_natCast]; omega) (by simp)
  cases division <;> unfold test unitBudget <;> dsimp only <;> omega

theorem scan_erasure (division : Bool) (n : Nat) (divisors : List Nat) :
    (scan division n divisors).found = divisors.any (fun divisor => (test division n divisor).found) := by
  induction divisors with
  | nil => rfl
  | cons divisor rest ih =>
      by_cases hit : (test division n divisor).found = true
      · simp only [scan, hit, ite_true, List.any_cons, Bool.true_or]
      · have missed := Bool.eq_false_iff.mpr hit
        simp only [scan, hit, ite_false, List.any_cons, missed, Bool.false_or]
        exact ih

theorem scan_tests (division : Bool) (n : Nat) (divisors : List Nat) :
    (scan division n divisors).tests ≤ divisors.length := by
  induction divisors with
  | nil => rfl
  | cons divisor rest ih =>
      rw [scan]
      split <;> dsimp only <;> simp only [List.length_cons] <;> omega

theorem scan_complete_cost (division : Bool) (n : Nat) (divisors : List Nat)
    (bounded : ∀ divisor ∈ divisors, divisor.size ≤ 6) :
    (scan division n divisors).work ≤ divisors.length * unitBudget n + 1 := by
  induction divisors with
  | nil => simp [scan]
  | cons divisor rest ih =>
      have first := test_cost division n divisor (bounded divisor List.mem_cons_self)
      have later := ih (fun value member => bounded value (List.mem_cons_of_mem divisor member))
      rw [scan]
      split <;> dsimp only <;>
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul] <;> omega

structure Report where
  verdict : Option Bool
  work : Nat

def compute (n : Nat) : Report :=
  let member := scan false n small
  if member.found then ⟨some true, member.work + 1⟩ else
    let paid := member.work + charge n 2 + 3
    if n < 2 then ⟨some false, paid + 1⟩ else
      let divided := scan true n small
      ⟨if divided.found then some false else none, paid + divided.work + 2⟩

def budget (n : Nat) : Nat := 2 * (small.length * unitBudget n + 1) + charge n 2 + 6

theorem enters_domain (n : Nat) (entered : (compute n).verdict = none) : 2 ≤ n := by
  unfold compute at entered
  dsimp only at entered
  split at entered
  · cases entered
  · split at entered
    · cases entered
    · omega

theorem complete_cost (n : Nat) : (compute n).work ≤ budget n := by
  have member := scan_complete_cost false n small small_bits
  have divided := scan_complete_cost true n small small_bits
  unfold compute budget
  dsimp only
  split
  · dsimp only; omega
  · dsimp only
    split <;> dsimp only <;> omega

end Cryptopals.SEAEntryScreenWork
