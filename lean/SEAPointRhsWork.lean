import SEAModularRootCorrespondence

set_option autoImplicit false
set_option Elab.async false

/-! Raw x^3+a*x+b construction before the bounded manual root call.
Original signed coefficient heights are retained; field width alone is
not a bound for coefficients that have not yet been normalized. -/
namespace Cryptopals.SEAPointRhsWork

open SchoofCrtStepWork SEAFieldScalarWork

def rhs (a b : Int) (x : Nat) : Int := (x : Int) * x * x + a * x + b

def arithmeticCost (a b : Int) (x : Nat) : Nat :=
  charge x x + charge ((x : Int) * x) x + charge a x +
    charge ((x : Int) * x * x) (a * x) + charge ((x : Int) * x * x + a * x) b + 5

def inputBits (p : Nat) (a b : Int) : Nat := p.size + a.natAbs.size + b.natAbs.size + 4
def rawBits (p : Nat) (a b : Int) : Nat := 3 * inputBits p a b + 2
def arithmeticBudget (bits : Nat) : Nat := 5 * (2 * (4 * bits + 4) + 1)^2 + 5

theorem raw_temporaries (a b : Int) (x bits : Nat) (xBits : x.size ≤ bits)
    (aBits : a.natAbs.size ≤ bits) (bBits : b.natAbs.size ≤ bits) :
    ((x : Int) * x).natAbs.size ≤ 2 * bits ∧
      ((x : Int) * x * x).natAbs.size ≤ 3 * bits ∧
      (a * x).natAbs.size ≤ 2 * bits ∧
      ((x : Int) * x * x + a * x).natAbs.size ≤ 3 * bits + 1 ∧
      (rhs a b x).natAbs.size ≤ 3 * bits + 2 := by
  have cast : (x : Int).natAbs.size ≤ bits := by simpa only [Int.natAbs_natCast] using xBits
  have square := signed_product_bits (x : Int) x bits bits cast cast
  have cube := signed_product_bits ((x : Int) * x) x (2 * bits) bits (by omega) cast
  have ax := signed_product_bits a x bits bits aBits cast
  have sum := sum_bits ((x : Int) * x * x) (a * x) (3 * bits) (by omega) (by omega)
  have last := sum_bits ((x : Int) * x * x + a * x) b (3 * bits + 1) sum (by omega)
  exact ⟨by omega, by omega, by omega, sum, by simpa only [rhs] using last⟩

theorem arithmetic_complete_cost (a b : Int) (x bits : Nat) (xBits : x.size ≤ bits)
    (aBits : a.natAbs.size ≤ bits) (bBits : b.natAbs.size ≤ bits) :
    arithmeticCost a b x ≤ arithmeticBudget bits := by
  obtain ⟨square, cube, ax, sum, _⟩ := raw_temporaries a b x bits xBits aBits bBits
  let cap := 4 * bits + 4
  have cast : (x : Int).natAbs.size ≤ cap := by simp only [Int.natAbs_natCast]; dsimp only [cap]; omega
  have first := charge_bound x x cap cast cast
  have second := charge_bound ((x : Int) * x) x cap (by dsimp only [cap]; omega) cast
  have third := charge_bound a x cap (by dsimp only [cap]; omega) cast
  have fourth := charge_bound ((x : Int) * x * x) (a * x) cap (by dsimp only [cap]; omega) (by dsimp only [cap]; omega)
  have fifth := charge_bound ((x : Int) * x * x + a * x) b cap (by dsimp only [cap]; omega) (by dsimp only [cap]; omega)
  unfold arithmeticCost arithmeticBudget
  dsimp only [cap] at *
  omega

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (x : Nat) : SEAModularRootEntryWork.Report :=
  let root := SEAModularRootEntryWork.compute csharp p p.size (rhs a b x)
  ⟨root.value, arithmeticCost a b x + root.work + 3⟩

def budget (csharp : Bool) (p : Nat) (a b : Int) : Nat :=
  arithmeticBudget (inputBits p a b) + SEAModularRootEntryWork.budget csharp p p.size (rawBits p a b) + 3

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (x : Nat) (within : x ≤ p) :
    (compute csharp p a b x).work ≤ budget csharp p a b := by
  have xBits : x.size ≤ inputBits p a b := (Nat.size_le_size within).trans (by unfold inputBits; omega)
  have aBits : a.natAbs.size ≤ inputBits p a b := by unfold inputBits; omega
  have bBits : b.natAbs.size ≤ inputBits p a b := by unfold inputBits; omega
  have temporaries := raw_temporaries a b x (inputBits p a b) xBits aBits bBits
  have arithmetic := arithmetic_complete_cost a b x (inputBits p a b) xBits aBits bBits
  have root := SEAModularRootEntryWork.complete_cost csharp p p.size (rawBits p a b) (rhs a b x)
    (Nat.le_refl _) temporaries.2.2.2.2
  dsimp only [compute, budget]
  omega

theorem source_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (x : Nat) :
    (compute csharp p a b x).value =
      SEAManualSquareRoot59.manualRoot p p.size ((x : ZMod p)^3 + (a : ZMod p) * x + b) := by
  rw [compute, SEAModularRootCorrespondence.compute_erasure]
  congr 1
  simp only [rhs, Int.cast_add, Int.cast_mul, Int.cast_natCast, pow_succ, pow_zero, one_mul]

theorem returned_root (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (x y : Nat)
    (returned : (compute csharp p a b x).value = .ok (some y)) :
    (y : ZMod p)^2 = (x : ZMod p)^3 + (a : ZMod p) * x + b ∧ y < p := by
  have square := SEAModularRootCorrespondence.returned_root_sound csharp p p.size (rhs a b x) y returned
  simpa only [rhs, Int.cast_add, Int.cast_mul, Int.cast_natCast, pow_succ, pow_zero, one_mul] using square

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (x : Nat) :
    (compute false p a b x).value = (compute true p a b x).value := by
  rw [source_value, source_value]

end Cryptopals.SEAPointRhsWork
