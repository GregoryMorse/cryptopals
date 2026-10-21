import Pratt61
import DuplicateSignatureRSA

set_option autoImplicit false

/-! Literal outputs of the Challenge 61 Python/C# duplicate-RSA run. -/
namespace Cryptopals.ConcreteDuplicateRSA61Inputs

abbrev p : Nat := 256506591665354626269327547665898509323
abbrev q : Nat := 282840698749570181558994025078942162439
abbrev signature : Nat :=
  11118067146162198301837124888637374440239103184733190444552053483998549863705
abbrev message : Nat := 550901829308655243018962463833083997855370562535
abbrev exponent : Nat :=
  34038530502615220067101274431119002627959477714949081200026548804681257521443
abbrev privateExponent : Nat :=
  8291194931303435497405987757975604776300689393345674371732329921360867029295
abbrev residueP : Nat := 24403362675843152154052507037390991977
abbrev residueQ : Nat := 158975631133567689259057621831224713623

theorem p_prime : p.Prime := Pratt61.eve_p_prime
theorem q_prime : q.Prime := Pratt61.eve_q_prime

theorem p_q_coprime : p.Coprime q := by decide +kernel
theorem message_below_modulus : message < p * q := by decide
theorem exponent_matches_p : exponent % (p - 1) = residueP % (p - 1) := by decide
theorem exponent_matches_q : exponent % (q - 1) = residueQ % (q - 1) := by decide
theorem private_inverse_mod_lcm :
    exponent * privateExponent % Nat.lcm (p - 1) (q - 1) =
      1 % Nat.lcm (p - 1) (q - 1) := by decide +kernel

end Cryptopals.ConcreteDuplicateRSA61Inputs
