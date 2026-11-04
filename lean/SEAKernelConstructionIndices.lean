import SEAKernelConstructionCompletion
import SEAKernelSeriesNativeBounds

set_option autoImplicit false
set_option Elab.async false

/-! All retained-table and descending-extraction indices follow from the
original odd level, including the signed reverse-loop exit sentinel. Field
coefficient arithmetic and work-budget polynomials are arbitrary precision. -/
namespace Cryptopals.SEAKernelConstructionIndices

open SEACoefficientIndices

theorem power_array_access (d i j : Nat) (pair : i+j<d+1) :
    i<d+1 ∧ j<d+1 ∧ i+j<d+1 ∧ d+1-i ≤ d+1 := by omega

theorem retained_table_access (d count : Nat) (row : count<d) :
    count<d+1 ∧ count+1<d+1 ∧ count+1 ≤ d := by omega

theorem extraction_array_access (d shift offset : Nat) (row : shift ≤ d) (inside : offset<d+1-shift) :
    d-shift<d+1 ∧ shift<d+1 ∧ offset<d+1 ∧ shift+offset<d+1 := by omega

theorem extraction_direction (d shift : Nat) (row : shift ≤ d) :
    d-(d-shift)=shift ∧ d+1-shift=(d-shift)+1 := by omega

theorem source_unit_shape (ell : Nat) (large : 3 ≤ ell) (source : List Int) (shape : source.length=degree ell) :
    (SEAKernelPowerBuffers.unit source).length=degree ell+1 :=
  SEAKernelPowerBuffers.unit_length (degree ell) (degree_positive ell large) source shape

theorem native_power_controls (ell limit count i j : Nat) (large : 3 ≤ ell) (odd : ell%2=1)
    (fits : ell ≤ limit) (row : count<degree ell) (pair : i+j<degree ell+1) :
    degree ell+1 ≤ limit ∧ count+1 ≤ limit ∧ i+1 ≤ limit ∧ j+1 ≤ limit ∧ i+j ≤ limit := by
  have split := degree_split ell odd
  have positive := degree_positive ell large
  omega

theorem native_extraction_controls (ell limit shift offset : Nat) (large : 3 ≤ ell) (odd : ell%2=1)
    (fits : ell ≤ limit) (row : shift ≤ degree ell) (inside : offset<degree ell+1-shift) :
    degree ell+1 ≤ limit ∧ shift+1 ≤ limit ∧ offset+1 ≤ limit ∧ shift+offset ≤ limit ∧
      degree ell-shift ≤ limit ∧ degree ell+1-shift ≤ limit := by
  have split := degree_split ell odd
  have positive := degree_positive ell large
  omega

theorem signed_reverse_counter (d limit shift : Nat) (fits : d ≤ limit) (within : shift ≤ d+1) :
    -1 ≤ (d : Int)-(shift : Int) ∧ (d : Int)-(shift : Int) ≤ (limit : Int) := by omega

theorem signed_reverse_exit (d : Nat) : (d : Int)-((d+1 : Nat) : Int) = -1 := by omega

end Cryptopals.SEAKernelConstructionIndices
