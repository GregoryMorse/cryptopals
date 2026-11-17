import PrattField

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistParameters60

/-- Public challenge parameters and explicit finite-search configuration. -/
def field : Nat := 233970423115425145524320034830162017933
def baseOrder : Nat := 29246302889428143187362802287225875743
def coefficient : Int := 534
def shift : Int := 178
def scale : Int := 2
def width : Nat := field.size
def factorBits : Nat := 24
def factorLimit : Nat := 2^factorBits - 1
def factorFuel : Nat := 2^(factorBits - 1)
def coordinateStart : Nat := 2

instance : Fact field.Prime := ⟨PrattField.published_field_prime_literal⟩

theorem width_exact : width = 128 := by decide +kernel
theorem scalar_room : baseOrder < 2^width := by decide +kernel
theorem field_positive : 0 < field := (Fact.out : field.Prime).pos
theorem odd_base_order : baseOrder % 2 = 1 := by decide +kernel

end Cryptopals.TwistParameters60
