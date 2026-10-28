import SEASeriesReductionWork
import SchoofSubtractionRowWork

set_option autoImplicit false

/-! Signed field-scalar prices used by the Elkies programs. NumberTheory.Mod
uses one signed remainder and adds p only for a negative remainder; this is
distinct from the unconditional two-remainder eta-series policy. -/
namespace Cryptopals.SEAFieldScalarWork

open SchoofCrtStepWork

def normalize (csharp : Bool) (p : Nat) (value : Int) : Int :=
  if csharp then SubgroupCrt57.normalizedTmod value p else value % p

def normalizeCost (csharp : Bool) (p : Nat) (value : Int) : Nat :=
  if csharp then
    charge value p + charge (value.tmod p) 0 +
      (if value.tmod p < 0 then charge (value.tmod p) p else 0) + 5
  else charge value p + 2

def normalizeBudget (p inputBits : Nat) : Nat :=
  3 * (2 * (inputBits + p.size + 1) + 1)^2 + 5

theorem normalize_exact (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    normalize csharp p value = value % (p : Int) := by
  cases csharp
  · rfl
  · exact SubgroupCrt57.normalized_tmod_eq_emod value p (by exact_mod_cast positive)

theorem normalize_canonical (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    0 ≤ normalize csharp p value ∧ normalize csharp p value < (p : Int) := by
  rw [normalize_exact csharp p positive]
  have hp : (0 : Int) < p := by exact_mod_cast positive
  exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hp⟩

theorem normalize_bits (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    (normalize csharp p value).natAbs.size ≤ p.size :=
  canonical_bits _ p p.size (normalize_canonical csharp p positive value) (Nat.le_refl _)

theorem normalize_field (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    (normalize csharp p value : ZMod p) = (value : ZMod p) := by
  rw [normalize_exact csharp p positive]
  exact ZMod.intCast_mod value p

theorem normalization_host_agreement (p : Nat) (positive : 0 < p) (value : Int) :
    normalize false p value = normalize true p value := by
  rw [normalize_exact false p positive, normalize_exact true p positive]

theorem normalize_complete_cost (csharp : Bool) (p inputBits : Nat) (positive : 0 < p)
    (value : Int) (bounded : value.natAbs.size ≤ inputBits) :
    normalizeCost csharp p value ≤ normalizeBudget p inputBits := by
  let bits := inputBits + p.size + 1
  have hv : value.natAbs.size ≤ bits := by dsimp only [bits]; omega
  have hp : (p : Int).natAbs.size ≤ bits := by simp only [Int.natAbs_natCast]; dsimp only [bits]; omega
  have hr : (value.tmod p).natAbs.size ≤ bits :=
    (SEASeriesReductionWork.signed_remainder_bits value p positive).trans (by dsimp only [bits]; omega)
  have h0 : (0 : Int).natAbs.size ≤ bits := by simp
  have first := charge_bound value p bits hv hp
  have check := charge_bound (value.tmod p) 0 bits hr h0
  have correction := charge_bound (value.tmod p) p bits hr hp
  unfold normalizeCost normalizeBudget
  cases csharp <;> simp only [Bool.false_eq_true, ite_false, ite_true]
  · dsimp only [bits] at first; omega
  · split <;> dsimp only [bits] at first check correction <;> omega

theorem normalize_budget_mono (p left right : Nat) (le : left ≤ right) :
    normalizeBudget p left ≤ normalizeBudget p right := by
  unfold normalizeBudget
  gcongr

theorem sum_bits (left right : Int) (bits : Nat)
    (hl : left.natAbs.size ≤ bits) (hr : right.natAbs.size ≤ bits) :
    (left + right).natAbs.size ≤ bits + 1 := by
  have triangle := Int.natAbs_add_le left right
  have l := Nat.size_le.mp hl
  have r := Nat.size_le.mp hr
  apply Nat.size_le.mpr
  rw [pow_succ]
  omega

inductive Operation where
  | add | sub | mul | neg

def raw (op : Operation) (left right : Int) : Int :=
  match op with
  | .add => left + right
  | .sub => left - right
  | .mul => left * right
  | .neg => -left

structure Report where
  value : Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (op : Operation) (left right : Int) : Report :=
  let intermediate := raw op left right
  ⟨normalize csharp p intermediate, charge left right + normalizeCost csharp p intermediate + 3⟩

def budget (p bits : Nat) : Nat :=
  (2*bits+1)^2 + normalizeBudget p (2*bits+1) + 3

theorem raw_bits (op : Operation) (left right : Int) (bits : Nat)
    (hl : left.natAbs.size ≤ bits) (hr : right.natAbs.size ≤ bits) :
    (raw op left right).natAbs.size ≤ 2*bits+1 := by
  cases op with
  | add => exact (sum_bits left right bits hl hr).trans (by omega)
  | sub =>
      have negative : (-right).natAbs.size ≤ bits := by simpa only [Int.natAbs_neg] using hr
      exact (sum_bits left (-right) bits hl negative).trans (by omega)
  | mul => exact (signed_product_bits left right bits bits hl hr).trans (by omega)
  | neg => simpa only [raw, Int.natAbs_neg] using hl.trans (by omega : bits ≤ 2*bits+1)

theorem result_canonical (csharp : Bool) (p : Nat) (positive : 0 < p)
    (op : Operation) (left right : Int) :
    0 ≤ (compute csharp p op left right).value ∧ (compute csharp p op left right).value < p :=
  normalize_canonical csharp p positive _

theorem result_bits (csharp : Bool) (p : Nat) (positive : 0 < p)
    (op : Operation) (left right : Int) :
    (compute csharp p op left right).value.natAbs.size ≤ p.size :=
  normalize_bits csharp p positive _

theorem result_field (csharp : Bool) (p : Nat) (positive : 0 < p)
    (op : Operation) (left right : Int) :
    ((compute csharp p op left right).value : ZMod p) = (raw op left right : ZMod p) :=
  normalize_field csharp p positive _

theorem complete_cost (csharp : Bool) (p bits : Nat) (positive : 0 < p)
    (op : Operation) (left right : Int)
    (hl : left.natAbs.size ≤ bits) (hr : right.natAbs.size ≤ bits) :
    (compute csharp p op left right).work ≤ budget p bits := by
  have arithmetic := charge_bound left right bits hl hr
  have reduction := normalize_complete_cost csharp p (2*bits+1) positive _ (raw_bits op left right bits hl hr)
  change charge left right + normalizeCost csharp p (raw op left right) + 3 ≤ _
  unfold budget
  omega

theorem operation_host_agreement (p : Nat) (positive : 0 < p) (op : Operation) (left right : Int) :
    (compute false p op left right).value = (compute true p op left right).value :=
  normalization_host_agreement p positive _

end Cryptopals.SEAFieldScalarWork
