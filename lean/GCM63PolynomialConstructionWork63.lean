import GCM63ByteFramingWork63
import Solution8_63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! The source's zipped block differences and reverse-order coefficient
list, with one 128-bit XOR and one list cell charged per pair. -/
namespace Cryptopals.GCM63PolynomialConstructionWork63

abbrev Word := GF128Bit.Word

def zipXorWithWork : List Word → List Word → List Word × Nat
  | left :: leftRest, right :: rightRest =>
      let tail := zipXorWithWork leftRest rightRest
      ((left ^^^ right) :: tail.1, 129 + tail.2)
  | _, _ => ([], 0)

theorem zip_xor_result (left right : List Word) :
    (zipXorWithWork left right).1 =
      List.zipWith (· ^^^ ·) left right := by
  induction left generalizing right with
  | nil => cases right <;> rfl
  | cons head rest ih =>
      cases right with
      | nil => rfl
      | cons other later =>
          simp only [zipXorWithWork, List.zipWith_cons_cons]
          rw [ih]

theorem zip_xor_charge (left right : List Word) :
    (zipXorWithWork left right).2 =
      129 * (zipXorWithWork left right).1.length := by
  induction left generalizing right with
  | nil => cases right <;> rfl
  | cons head rest ih =>
      cases right with
      | nil => rfl
      | cons other later =>
          simp only [zipXorWithWork, List.length_cons]
          rw [ih]
          omega

def authenticationPolynomialWithWork
    (left right : List Word) (tagDifference : Word) :
    List Word × Nat :=
  let zipped := zipXorWithWork left right
  (tagDifference :: zipped.1.reverse,
    129 + zipped.2 + zipped.1.length)

theorem authentication_polynomial_result
    (left right : List Word) (tagDifference : Word) :
    (authenticationPolynomialWithWork left right tagDifference).1 =
      GCMNonceReuse.authenticationPolynomialWords
        left right tagDifference := by
  unfold authenticationPolynomialWithWork
    GCMNonceReuse.authenticationPolynomialWords
  dsimp only
  rw [zip_xor_result]

theorem authentication_polynomial_charge
    (left right : List Word) (tagDifference : Word) :
    (authenticationPolynomialWithWork left right tagDifference).2 =
      129 + 130 * (List.zipWith (· ^^^ ·) left right).length := by
  unfold authenticationPolynomialWithWork
  dsimp only
  rw [zip_xor_charge, zip_xor_result]
  omega

theorem chosen_authentication_polynomial_charge
    (left right : List Word) (tagDifference : Word)
    (leftLength : left.length = 5)
    (rightLength : right.length = 5) :
    (authenticationPolynomialWithWork left right tagDifference).2 =
      779 := by
  rw [authentication_polynomial_charge, List.length_zipWith,
    leftLength, rightLength]
  decide

end Cryptopals.GCM63PolynomialConstructionWork63