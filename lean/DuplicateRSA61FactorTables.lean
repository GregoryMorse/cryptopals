import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.NormNum.Prime

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The exact factor tables used by both hosts for the forged RSA primes.
Their product and primality are what make the primitive-root checks complete. -/
namespace Cryptopals.DuplicateRSA61FactorTables

private abbrev p : Nat := 256506591665354626269327547665898509323
private abbrev q : Nat := 282840698749570181558994025078942162439

def pFactors : List Nat :=
  [2, 5077, 185971, 162989, 50873, 28661, 182009, 83117, 37783]

def qFactors : List Nat :=
  [2, 120551, 37199, 70879, 15329, 77137, 1327, 92987, 74377, 41]

theorem p_factor_table_complete : pFactors.prod = p - 1 := by decide +kernel
theorem q_factor_table_complete : qFactors.prod = q - 1 := by decide +kernel

theorem p_factor_table_primes : ∀ n ∈ pFactors, n.Prime := by
  norm_num [pFactors]

theorem q_factor_table_primes : ∀ n ∈ qFactors, n.Prime := by
  norm_num [qFactors]

end Cryptopals.DuplicateRSA61FactorTables
