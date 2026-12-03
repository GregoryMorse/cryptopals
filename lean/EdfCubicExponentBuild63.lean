import EdfCubicIdentity63

set_option autoImplicit false
set_option Elab.async false

/-! A source-shaped, division-free construction of the cubic EDF exponent. -/
namespace Cryptopals.EdfCubicExponentBuild63

def buildPairs : Nat -> Nat
  | 0 => 0
  | pairs + 1 => buildPairs pairs + 2 ^ (2 * pairs)

theorem build_pairs_exact (pairs : Nat) :
    3 * buildPairs pairs + 1 = 2 ^ (2 * pairs) := by
  induction pairs with
  | zero => norm_num [buildPairs]
  | succ pairs ih =>
      have power : 2 ^ (2 * (pairs + 1)) = 4 * 2 ^ (2 * pairs) := by
        calc
          2 ^ (2 * (pairs + 1)) = 2 ^ (2 * pairs + 2) := by congr 1
          _ = 2 ^ (2 * pairs) * 2 ^ 2 := by rw [pow_add]
          _ = 4 * 2 ^ (2 * pairs) := by ring
      simp only [buildPairs]
      rw [power]
      omega

theorem build_pairs_width (pairs : Nat) :
    buildPairs pairs < 2 ^ (2 * pairs) := by
  have exact := build_pairs_exact pairs
  omega

theorem build_pairs_eq_component (degree : Nat) :
    buildPairs (64 * degree) = EdfCubicIdentity63.componentExponent degree := by
  have power : 2 ^ (2 * (64 * degree)) = 2 ^ (128 * degree) := by
    congr 1
    omega
  have built := build_pairs_exact (64 * degree)
  rw [power] at built
  have quotient := EdfCubicIdentity63.component_exponent_exact degree
  have positive : 0 < 2 ^ (128 * degree) := by positivity
  omega

/-- One bounded shift and one addition on at most 128*degree+1 bits, plus
32 bits for the loop's index and branch, for each alternating bit. -/
def buildBitCharge (degree : Nat) : Nat :=
  (64 * degree) * (2 * (128 * degree + 1) + 32)

theorem build_bit_charge_degree_four (degree : Nat) (small : degree <= 4) :
    buildBitCharge degree <= 270848 := by
  interval_cases degree <;> decide +kernel

end Cryptopals.EdfCubicExponentBuild63
