import SEAEtaParameterBounds

set_option autoImplicit false

/-! The literal Newton shift is a floor-division carry.  In particular the
two signed subtractions in the source cannot underflow, the carry is at
most one, and every shifted product writes only allocated cells. -/
namespace Cryptopals.SEAEtaNewtonWeights

def weight (ell v i : Nat) : Nat := i*v/ell
def carry (ell v i j : Nat) : Nat := weight ell v i-weight ell v j-weight ell v (i-j)

theorem split_product (v i j : Nat) (reached : j ≤ i) : i*v=j*v+(i-j)*v := by
  have split : j+(i-j)=i := by omega
  calc
    i*v=(j+(i-j))*v := congrArg (fun n => n*v) split.symm
    _=j*v+(i-j)*v := Nat.add_mul _ _ _

theorem floor_carry (ell v i j : Nat) (positive : 0<ell) (reached : j ≤ i) :
    weight ell v j+weight ell v (i-j) ≤ weight ell v i ∧
      weight ell v i ≤ weight ell v j+weight ell v (i-j)+1 := by
  have a := Nat.mod_add_div (i*v) ell
  have b := Nat.mod_add_div (j*v) ell
  have c := Nat.mod_add_div ((i-j)*v) ell
  have ar := Nat.mod_lt (i*v) positive
  have br := Nat.mod_lt (j*v) positive
  have cr := Nat.mod_lt ((i-j)*v) positive
  have product := split_product v i j reached
  unfold weight
  constructor
  · by_contra invalid
    have difference : i*v/ell+1 ≤ j*v/ell+(i-j)*v/ell := by omega
    have scaled := Nat.mul_le_mul_left ell difference
    simp only [Nat.mul_add,Nat.mul_one] at scaled
    omega
  · by_contra invalid
    have difference : j*v/ell+(i-j)*v/ell+2 ≤ i*v/ell := by omega
    have scaled := Nat.mul_le_mul_left ell difference
    simp only [Nat.mul_add,Nat.mul_two] at scaled
    omega

theorem carry_le_one (ell v i j : Nat) (positive : 0<ell) (reached : j ≤ i) :
    carry ell v i j ≤ 1 := by
  have := floor_carry ell v i j positive reached
  unfold carry
  omega

theorem carry_cases (ell v i j : Nat) (positive : 0<ell) (reached : j ≤ i) :
    carry ell v i j=0 ∨ carry ell v i j=1 := by
  have := carry_le_one ell v i j positive reached
  omega

theorem signed_shift (ell v i j : Nat) (positive : 0<ell) (reached : j ≤ i) :
    (weight ell v i : Int)-(weight ell v j : Int)-(weight ell v (i-j) : Int)=
      (carry ell v i j : Int) := by
  have := floor_carry ell v i j positive reached
  unfold carry
  omega

theorem first_subtraction (ell v i j : Nat) (positive : 0<ell) (reached : j ≤ i) :
    (weight ell v i : Int)-(weight ell v j : Int) ≥ 0 := by
  have := floor_carry ell v i j positive reached
  omega

theorem remainder_identity (ell v i j : Nat) (positive : 0<ell) (reached : j ≤ i) :
    ell*carry ell v i j+(i*v)%ell=(j*v)%ell+((i-j)*v)%ell := by
  have a := Nat.mod_add_div (i*v) ell
  have b := Nat.mod_add_div (j*v) ell
  have c := Nat.mod_add_div ((i-j)*v) ell
  have floor := floor_carry ell v i j positive reached
  have product := split_product v i j reached
  have add : carry ell v i j+weight ell v j+weight ell v (i-j)=weight ell v i := by
    unfold carry
    omega
  unfold weight at add
  nlinarith

theorem carry_from_remainders (ell v i j : Nat) (positive : 0<ell) (reached : j ≤ i) :
    carry ell v i j=if ell ≤ (j*v)%ell+((i-j)*v)%ell then 1 else 0 := by
  have identity := remainder_identity ell v i j positive reached
  have remainder := Nat.mod_lt (i*v) positive
  have cases := carry_cases ell v i j positive reached
  split <;> rcases cases with h|h <;> simp only [h,Nat.mul_zero,Nat.mul_one] at identity ⊢ <;> omega

theorem retained_positive (ell v i j precision : Nat) (positive : 0<ell)
    (reached : j ≤ i) (room : 2 ≤ precision) : 0<precision-carry ell v i j := by
  have := carry_le_one ell v i j positive reached
  omega

theorem shifted_write (ell v i j precision k : Nat)
    (inside : k<precision-carry ell v i j) : k+carry ell v i j<precision := by omega

theorem previous_stage (i j : Nat) (positive : 0<j) (reached : j ≤ i) : i-j < i := by omega

theorem native_shift_domain (ell verification i j limit : Nat) (positive : 0<ell)
    (stage : i ≤ ell+1) (reached : j ≤ i) (allocated : SEAEtaParameterBounds.expanded ell verification ≤ limit) :
    weight ell (SEAEtaParameters.sourceV ell) i ≤ limit ∧
    weight ell (SEAEtaParameters.sourceV ell) j ≤ limit ∧
    weight ell (SEAEtaParameters.sourceV ell) (i-j) ≤ limit ∧
    carry ell (SEAEtaParameters.sourceV ell) i j ≤ limit ∧
    SEAEtaParameterBounds.precision ell verification-carry ell (SEAEtaParameters.sourceV ell) i j ≤ limit := by
  have p := SEAEtaParameterBounds.prefix_inside ell verification positive
  have cover := SEAEtaParameterBounds.precision_covers ell verification
  have a := SEAEtaParameterBounds.weight_bound ell i positive stage
  have b := SEAEtaParameterBounds.weight_bound ell j positive (by omega)
  have c := SEAEtaParameterBounds.weight_bound ell (i-j) positive (by omega)
  have d := carry_le_one ell (SEAEtaParameters.sourceV ell) i j positive reached
  change i*SEAEtaParameters.sourceV ell/ell ≤ limit ∧ _
  dsimp only [weight,SEAEtaParameterBounds.weight] at *
  omega

end Cryptopals.SEAEtaNewtonWeights
