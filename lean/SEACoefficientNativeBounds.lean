import SEACoefficientCheckedWork

set_option autoImplicit false
set_option Elab.async false

/-! Source counter and buffer-index bounds from the original odd auxiliary
level. The limit is the host's validated nonnegative index maximum, not an
assumed successful execution. Large denominator PRODUCTS stay arbitrary
precision; only their separately proved factors use native indices. -/
namespace Cryptopals.SEACoefficientNativeBounds

open SEACoefficientIndices

theorem precision_split (ell : Nat) (large : 3 ≤ ell) (odd : ell%2=1) :
    2*terms ell+3=ell := by
  have split := degree_split ell odd
  have len := terms_length ell large
  omega

theorem fixed_cursors_fit (ell limit : Nat) (large : 3 ≤ ell) (fits : ell ≤ limit) :
    1 ≤ limit ∧ 2 ≤ limit ∧ 3 ≤ limit := by omega

theorem buffer_lengths_fit (ell limit : Nat) (large : 3 ≤ ell) (odd : ell%2=1) (fits : ell ≤ limit) :
    terms ell+1 ≤ limit ∧ terms ell+2 ≤ limit ∧ terms ell+3 ≤ limit := by
  have split := precision_split ell large odd
  omega

theorem direct_control_fits (ell limit k : Nat) (large : 3 ≤ ell) (odd : ell%2=1)
    (fits : ell ≤ limit) (entered : 3 ≤ k) (within : k ≤ terms ell) :
    k+1 ≤ limit ∧ k-1 ≤ limit ∧ k-2 ≤ limit ∧ 2*k ≤ limit ∧ 2*k+3 ≤ limit := by
  have split := precision_split ell large odd
  omega

theorem ode_control_fits (ell limit n : Nat) (large : 3 ≤ ell) (odd : ell%2=1)
    (fits : ell ≤ limit) (entered : 2 ≤ n) (within : n ≤ terms ell+1) :
    n+1 ≤ limit ∧ n-1 ≤ limit ∧ n-2 ≤ limit ∧ 2*n ≤ limit ∧ 2*n+1 ≤ limit := by
  have split := precision_split ell large odd
  omega

theorem output_copy_inside (precision offset : Nat) (within : offset < precision) :
    2+offset < precision+2 ∧ 1+offset < precision+1 := by omega

theorem output_shape (precision : Nat) :
    2+precision=precision+2 ∧ 1+precision=precision+1 := by omega

theorem auxiliary_return_iff (directCsharp odeCsharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (field : 3<p) (large : 3 ≤ ell) (odd : ell%2=1) (a b : Int) :
    (∃ answer, (SEACoefficientCheckedWork.compute directCsharp odeCsharp p (terms ell) a b).value=some answer) ↔ ell<p := by
  rw [SEACoefficientCheckedWork.return_iff_characteristic directCsharp odeCsharp p (terms ell) field a b,
    precision_split ell large odd]

theorem auxiliary_complete_cost (directCsharp odeCsharp : Bool) (p ell parameterBits : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    (SEACoefficientCheckedWork.compute directCsharp odeCsharp p (terms ell) a b).work ≤
      SEACoefficientCheckedWork.budget p parameterBits (terms ell) :=
  SEACoefficientCheckedWork.complete_cost directCsharp odeCsharp p parameterBits (terms ell) a b ha hb

end Cryptopals.SEACoefficientNativeBounds
