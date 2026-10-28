import SEAFieldScalarWork
import SchoofBinaryPowerWork

set_option autoImplicit false

/-! Complete scalar square-and-multiply prices, including the unused final
square, signed input normalization and all initial/terminal controls.
No prime-field hypothesis is needed: every positive modulus is supported. -/
namespace Cryptopals.SEAFieldPowerWork

open SchoofCrtStepWork SEAFieldScalarWork

def multiply (p : Nat) (left right : Int) (_state : Unit) : SchoofBinaryPowerWork.Step Int Unit :=
  ⟨left*right % (p : Int), (), charge left right + charge (left*right) p + 4⟩

def unitBudget (p : Nat) : Nat := (2*p.size+1)^2 + (3*p.size+1)^2 + 4

theorem native_product_remainder (p : Nat) (left right : Int) (hl : 0 ≤ left) (hr : 0 ≤ right) :
    (left*right).tmod (p : Int) = left*right % (p : Int) := by
  rw [Int.tmod_eq_emod, ite_eq_left (Or.inl (mul_nonneg hl hr))]
  simp only [Int.natCast_zero, sub_zero]

theorem multiply_canonical (p : Nat) (positive : 0 < p) (left right : Int) (state : Unit) :
    0 ≤ (multiply p left right state).value ∧ (multiply p left right state).value < p := by
  have hp : (0 : Int) < p := by exact_mod_cast positive
  exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hp⟩

theorem multiply_cost (p : Nat) (left right : Int) (state : Unit)
    (hl : 0 ≤ left ∧ left < p) (hr : 0 ≤ right ∧ right < p) :
    (multiply p left right state).cost ≤ unitBudget p := by
  have l := canonical_bits left p p.size hl (Nat.le_refl _)
  have r := canonical_bits right p p.size hr (Nat.le_refl _)
  have product := signed_product_bits left right p.size p.size l r
  have first := charge_bound left right p.size l r
  have second := SchoofSubtractionRowWork.charge_of_sizes (left*right) p (2*p.size) p.size
    (by simpa only [two_mul] using product) (by simp)
  change charge (left*right) p ≤ (2*p.size+p.size+1)^2 at second
  change charge left right + charge (left*right) p + 4 ≤ _
  unfold unitBudget
  have same : 2*p.size+p.size+1=3*p.size+1 := by omega
  rw [same] at second
  omega

def run (p exponent : Nat) (acc base : Int) : SchoofBinaryPowerWork.Report Int Unit :=
  SchoofBinaryPowerWork.loop (multiply p) exponent acc base ()

theorem run_erasure (p exponent : Nat) (acc base : Int) :
    (run p exponent acc base).value =
      SchoofSourceBinaryPower.loop (fun left right : Int => left*right % (p : Int)) exponent acc base := by
  exact SchoofBinaryPowerWork.erases (multiply p) (fun left right : Int => left*right % (p : Int))
    (fun _ => True) (by intros; trivial) (by intros; rfl) exponent acc base () True.intro

theorem run_field (p exponent : Nat) (acc base : Int) :
    ((run p exponent acc base).value : ZMod p) = (acc : ZMod p)*(base : ZMod p)^exponent := by
  rw [run_erasure]
  exact SchoofSourceBinaryPower.loop_meaning (fun left right : Int => left*right % (p : Int))
    (fun value : Int => (value : ZMod p)) (by intro left right; simp) exponent acc base

theorem rounds_exact (p exponent : Nat) (acc base : Int) :
    (run p exponent acc base).rounds = exponent.size :=
  SchoofBinaryPowerWork.rounds_exact (multiply p) exponent acc base ()

theorem calls_exact (p exponent : Nat) (acc base : Int) :
    (run p exponent acc base).calls = exponent.size + SchoofBinaryPowerWork.ones exponent :=
  SchoofBinaryPowerWork.calls_exact (multiply p) exponent acc base ()

theorem run_complete_cost (p exponent exponentBits : Nat) (positive : 0 < p)
    (within : exponent.size ≤ exponentBits) (acc base : Int)
    (ha : 0 ≤ acc ∧ acc < p) (hb : 0 ≤ base ∧ base < p) :
    (0 ≤ (run p exponent acc base).value ∧ (run p exponent acc base).value < p) ∧
      (0 ≤ (run p exponent acc base).base ∧ (run p exponent acc base).base < p) ∧
      (run p exponent acc base).cost ≤ exponent.size*(2*unitBudget p+SchoofBinaryPowerWork.bitBudget exponentBits)+1 := by
  have all := SchoofBinaryPowerWork.bounded_cost (multiply p)
    (fun value : Int => 0 ≤ value ∧ value < p) (fun _ => True) (unitBudget p) exponentBits
    (by intro left right state hl hr _; exact ⟨multiply_canonical p positive left right state,True.intro,multiply_cost p left right state hl hr⟩)
    exponent within acc base () ha hb True.intro
  exact ⟨all.1,all.2.1,all.2.2.2⟩

def prepareCost (csharp : Bool) (p exponent : Nat) (base : Int) : Nat :=
  charge exponent 0 + charge p 0 + charge 1 p + normalizeCost csharp p base + 10

def prepareBudget (p inputBits exponentBits : Nat) : Nat :=
  (exponentBits+1)^2 + (p.size+1)^2 + (p.size+2)^2 + normalizeBudget p inputBits + 10

def compute (csharp : Bool) (p : Nat) (base : Int) (exponent : Nat) : SchoofBinaryPowerWork.Report Int Unit :=
  let done := run p exponent (1 % (p : Int)) (normalize csharp p base)
  {done with cost := done.cost + prepareCost csharp p exponent base}

def budget (p inputBits exponentBits : Nat) : Nat :=
  exponentBits*(2*unitBudget p+SchoofBinaryPowerWork.bitBudget exponentBits)+1+
    prepareBudget p inputBits exponentBits

theorem initial_one_canonical (p : Nat) (positive : 0 < p) :
    0 ≤ (1 : Int) % p ∧ (1 : Int) % p < p := by
  have hp : (0 : Int) < p := by exact_mod_cast positive
  exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hp⟩

theorem compute_canonical (csharp : Bool) (p : Nat) (positive : 0 < p) (base : Int) (exponent : Nat) :
    0 ≤ (compute csharp p base exponent).value ∧ (compute csharp p base exponent).value < p :=
  (run_complete_cost p exponent exponent.size positive (Nat.le_refl _) _ _
    (initial_one_canonical p positive) (normalize_canonical csharp p positive base)).1

theorem compute_bits (csharp : Bool) (p : Nat) (positive : 0 < p) (base : Int) (exponent : Nat) :
    (compute csharp p base exponent).value.natAbs.size ≤ p.size :=
  canonical_bits _ p p.size (compute_canonical csharp p positive base exponent) (Nat.le_refl _)

theorem compute_field (csharp : Bool) (p : Nat) (positive : 0 < p) (base : Int) (exponent : Nat) :
    ((compute csharp p base exponent).value : ZMod p) = (base : ZMod p)^exponent := by
  change ((run p exponent (1 % (p : Int)) (normalize csharp p base)).value : ZMod p) = _
  rw [run_field, normalize_field csharp p positive]
  simp

theorem prepare_cost (csharp : Bool) (p inputBits exponentBits exponent : Nat) (positive : 0 < p)
    (base : Int) (hb : base.natAbs.size ≤ inputBits) (he : exponent.size ≤ exponentBits) :
    prepareCost csharp p exponent base ≤ prepareBudget p inputBits exponentBits := by
  have exp := SchoofSubtractionRowWork.charge_of_sizes exponent 0 exponentBits 0 (by simpa using he) (by decide)
  have modulus := SchoofSubtractionRowWork.charge_of_sizes p 0 p.size 0 (by simp) (by decide)
  have one := SchoofSubtractionRowWork.charge_of_sizes 1 p 1 p.size (by decide) (by simp)
  have norm := normalize_complete_cost csharp p inputBits positive base hb
  change charge exponent 0 ≤ (exponentBits+0+1)^2 at exp
  change charge p 0 ≤ (p.size+0+1)^2 at modulus
  change charge 1 p ≤ (1+p.size+1)^2 at one
  simp only [Nat.add_zero] at exp modulus
  have same : 1+p.size+1=p.size+2 := by omega
  rw [same] at one
  unfold prepareCost prepareBudget
  omega

theorem complete_cost (csharp : Bool) (p inputBits exponentBits exponent : Nat) (positive : 0 < p)
    (base : Int) (hb : base.natAbs.size ≤ inputBits) (he : exponent.size ≤ exponentBits) :
    (compute csharp p base exponent).cost ≤ budget p inputBits exponentBits := by
  have loop := (run_complete_cost p exponent exponentBits positive he _ _
    (initial_one_canonical p positive) (normalize_canonical csharp p positive base)).2.2
  have preparation := prepare_cost csharp p inputBits exponentBits exponent positive base hb he
  have larger := Nat.mul_le_mul_right (2*unitBudget p+SchoofBinaryPowerWork.bitBudget exponentBits) he
  change (run p exponent (1 % (p : Int)) (normalize csharp p base)).cost + prepareCost csharp p exponent base ≤ _
  unfold budget
  omega

theorem compute_counts (csharp : Bool) (p : Nat) (base : Int) (exponent : Nat) :
    (compute csharp p base exponent).rounds = exponent.size ∧
      (compute csharp p base exponent).calls = exponent.size + SchoofBinaryPowerWork.ones exponent :=
  ⟨rounds_exact p exponent _ _,calls_exact p exponent _ _⟩

theorem host_agreement (p : Nat) (positive : 0 < p) (base : Int) (exponent : Nat) :
    (compute false p base exponent).value = (compute true p base exponent).value := by
  change (run p exponent (1 % (p : Int)) (normalize false p base)).value =
    (run p exponent (1 % (p : Int)) (normalize true p base)).value
  rw [normalization_host_agreement p positive base]

end Cryptopals.SEAFieldPowerWork
