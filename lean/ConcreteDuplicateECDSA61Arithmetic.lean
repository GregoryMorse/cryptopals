import Std

/-! Kernel-checked modular scalars from the two Challenge 61 host runs.
Keeping large numeral reductions separate from elliptic-curve geometry
preserves the preferred Lean memory budget. -/
namespace Cryptopals.ConcreteDuplicateECDSA61Arithmetic

abbrev order : Nat := 29246302889428143187362802287225875743
abbrev hash : Nat := 550901829308655243018962463833083997855370562535
abbrev r : Nat := 18823971629908986161849888554206391952
abbrev s : Nat := 22743746501825910843330874883473695457
abbrev secret : Nat := 19088743
abbrev nonce : Nat := 20987654321
abbrev chosen : Nat := 1193046
abbrev u₁ : Nat := 11764942254090620638972971756628383933
abbrev u₂ : Nat := 13369087439293274814689189763172801374
abbrev coefficient : Nat := 8836445469697667016030990787665972199
abbrev inverseCoefficient : Nat := 19160322846075921874031071812020448762
abbrev forgedScalar : Nat := 11204145608287450442926311607976434335
abbrev forgedPublicScalar : Nat := 9119468887329204108210470979343420517

theorem signature_equation :
    s * nonce % order = (hash + secret * r) % order := by decide +kernel

theorem verification_coefficients :
    u₁ * s % order = hash % order ∧
    u₂ * s % order = r := by decide +kernel

theorem old_scalar_is_nonce :
    (u₁ + u₂ * secret) % order = nonce := by decide +kernel

theorem new_coefficient_and_inverse :
    (u₁ + u₂ * chosen) % order = coefficient ∧
    coefficient * inverseCoefficient % order = 1 := by decide +kernel

theorem forged_base_scalar :
    inverseCoefficient * nonce % order = forgedScalar := by decide +kernel

theorem forged_public_scalar :
    chosen * forgedScalar % order = forgedPublicScalar := by decide +kernel

theorem new_scalar_is_nonce :
    (u₁ + u₂ * chosen) * forgedScalar % order = nonce := by decide +kernel

theorem signature_x_coordinate :
    106562880298193415723938295415884019181 % order = r := by decide +kernel

end Cryptopals.ConcreteDuplicateECDSA61Arithmetic
