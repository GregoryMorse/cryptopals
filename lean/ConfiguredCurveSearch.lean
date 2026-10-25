import ConfiguredGroupSearch
import CanonicalPointKey

set_option autoImplicit false

/-! Additive-group and published-curve instances of the configured search.
These are exact finite group calculations, with no protocol or oracle.
The entire 32-bit interval uses the already-certified prime-order base. -/
namespace Cryptopals.ConfiguredCurveSearch

open Cryptopals.ConfiguredGroupSearch
open Cryptopals.ConcreteCurve

theorem additive_python_exact {G : Type*} [AddCommGroup G] [DecidableEq G]
    (hash : Multiplicative G → Nat) (base target : G) (upper exponent : Nat)
    (within : exponent ≤ upper) (equation : target = exponent • base)
    (orderBound : upper < addOrderOf base) :
    python hash (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper = some exponent := by
  apply python_exact hash (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper exponent within
  · exact congrArg Multiplicative.ofAdd equation
  · exact orderBound

theorem additive_csharp_exact {G : Type*} [AddCommGroup G] [DecidableEq G]
    (hash : Multiplicative G → Nat) (base target : G) (upper exponent : Nat)
    (within : exponent ≤ upper) (equation : target = exponent • base)
    (orderBound : upper < addOrderOf base) :
    csharp hash (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper = some exponent := by
  apply csharp_exact hash (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper exponent within
  · exact congrArg Multiplicative.ofAdd equation
  · exact orderBound

abbrev Point := (curve 11279326).Point

def pythonHash (point : Multiplicative Point) : Nat := Cryptopals.CanonicalPointKey.pythonHash point.toAdd
def csharpHash (point : Multiplicative Point) : Nat := Cryptopals.CanonicalPointKey.csharpHash point.toAdd

theorem published_32_bit_order (upper : Nat) (within : upper ≤ 2 ^ 32 - 1) :
    upper < addOrderOf challenge60BasePoint := by
  rw [challenge60_base_exact_order]
  exact lt_of_le_of_lt within (by decide)

theorem published_32_bit_python (upper exponent : Nat)
    (upperBound : upper ≤ 2 ^ 32 - 1) (within : exponent ≤ upper) :
    python pythonHash (Multiplicative.ofAdd challenge60BasePoint)
      (Multiplicative.ofAdd (exponent • challenge60BasePoint)) upper = some exponent :=
  additive_python_exact pythonHash _ _ upper exponent within rfl (published_32_bit_order upper upperBound)

theorem published_32_bit_csharp (upper exponent : Nat)
    (upperBound : upper ≤ 2 ^ 32 - 1) (within : exponent ≤ upper) :
    csharp csharpHash (Multiplicative.ofAdd challenge60BasePoint)
      (Multiplicative.ofAdd (exponent • challenge60BasePoint)) upper = some exponent :=
  additive_csharp_exact csharpHash _ _ upper exponent within rfl (published_32_bit_order upper upperBound)

theorem interval_subtraction {G : Type*} [AddCommGroup G] (base : G) (start exponent : Nat)
    (lower : start ≤ exponent) : exponent • base - start • base = (exponent - start) • base := by
  have split : exponent = start + (exponent - start) := by omega
  nth_rewrite 1 [split]
  rw [add_nsmul]
  abel

theorem published_interval_exact (start exponent width : Nat)
    (lower : start ≤ exponent) (within : exponent - start ≤ width) (bounded : width ≤ 2 ^ 32 - 1) :
    python pythonHash (Multiplicative.ofAdd challenge60BasePoint)
      (Multiplicative.ofAdd (exponent • challenge60BasePoint - start • challenge60BasePoint)) width =
        some (exponent - start) ∧
    csharp csharpHash (Multiplicative.ofAdd challenge60BasePoint)
      (Multiplicative.ofAdd (exponent • challenge60BasePoint - start • challenge60BasePoint)) width =
        some (exponent - start) := by
  rw [interval_subtraction _ start exponent lower]
  exact ⟨published_32_bit_python width (exponent - start) bounded within,
    published_32_bit_csharp width (exponent - start) bounded within⟩

end Cryptopals.ConfiguredCurveSearch
