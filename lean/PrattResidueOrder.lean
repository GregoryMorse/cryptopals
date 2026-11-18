import PrattConstruct
import CyclicAffineFibers

set_option autoImplicit false

/-! The root of a verified Lucas–Pratt certificate supplies a generator of the
nonzero prime-field residues. All numerical powers use the existing modular
power function. -/
namespace Cryptopals.PrattResidueOrder

open ModularArithmetic PrattTree

theorem checked_order (n witness : Nat) (children : List Certificate)
    (valid : validate (.node n witness children) = true) :
    orderOf (witness : ZMod n) = n - 1 := by
  obtain ⟨localValid, descends⟩ := (validate_node_iff n witness children).mp valid
  obtain ⟨large, _, product, full, lower⟩ :=
    (local_check_iff n witness (children.map value)).mp localValid
  apply orderOf_eq_of_pow_and_pow_div_prime (by omega)
    ((residue_test_iff n witness (n - 1) large).mp full)
  intro q prime divides
  have childPrimes : ∀ r ∈ children.map value, r.Prime := by
    intro r member
    obtain ⟨child, inside, rfl⟩ := List.mem_map.mp member
    exact validate_sound child (descends child inside)
  have member := mem_list_primes_of_dvd_prod prime.prime (fun r inside => (childPrimes r inside).prime)
    (product.symm ▸ divides)
  exact (not_congr (residue_test_iff n witness ((n - 1) / q) large)).mp (lower q member)

private theorem residue_value (n witness exponent : Nat) (_positive : 0 < n) :
    ((witness : ZMod n) ^ exponent).val = powMod witness exponent n := by
  have : NeZero n := ⟨_positive.ne'⟩
  rw [← Nat.cast_pow, ZMod.val_natCast, powMod_eq]

theorem modular_powers_equal_iff (n witness left right : Nat) (children : List Certificate)
    (valid : validate (.node n witness children) = true) :
    powMod witness left n = powMod witness right n ↔ left % (n - 1) = right % (n - 1) := by
  have prime : n.Prime := validate_sound _ valid
  have : NeZero n := ⟨prime.ne_zero⟩
  have order := checked_order n witness children valid
  have finite : IsOfFinOrder (witness : ZMod n) := orderOf_pos_iff.mp (by
    rw [order]
    exact Nat.sub_pos_of_lt prime.one_lt)
  rw [← residue_value n witness left prime.pos, ← residue_value n witness right prime.pos]
  rw [(ZMod.val_injective n).eq_iff, finite.pow_inj_mod, order]

theorem nonzero_power_bounds (n witness exponent : Nat) (children : List Certificate)
    (valid : validate (.node n witness children) = true) :
    0 < powMod witness exponent n ∧ powMod witness exponent n < n := by
  have prime : n.Prime := validate_sound _ valid
  have : Fact n.Prime := ⟨prime⟩
  have order := checked_order n witness children valid
  have unit : IsUnit (witness : ZMod n) :=
    (orderOf_pos_iff.mp (by
      rw [order]
      exact Nat.sub_pos_of_lt prime.one_lt)).isUnit
  refine ⟨?_, powMod_bound _ _ _ prime.pos⟩
  rw [← residue_value n witness exponent prime.pos, Nat.pos_iff_ne_zero]
  exact fun zero => (unit.pow exponent).ne_zero
    (ZMod.val_injective n (zero.trans ZMod.val_zero.symm))

theorem canonical_power_unique (n witness residue : Nat) (children : List Certificate)
    (valid : validate (.node n witness children) = true) (positive : 0 < residue)
    (canonical : residue < n) :
    ∃! exponent : Fin (n - 1), powMod witness exponent.val n = residue := by
  let index (exponent : Fin (n - 1)) : Fin (n - 1) :=
    ⟨powMod witness exponent.val n - 1, by
      have bounds := nonzero_power_bounds n witness exponent.val children valid
      omega⟩
  have injective : Function.Injective index := by
    intro left right equal
    have values := congrArg Fin.val equal
    change powMod witness left.val n - 1 = powMod witness right.val n - 1 at values
    have leftBounds := nonzero_power_bounds n witness left.val children valid
    have rightBounds := nonzero_power_bounds n witness right.val children valid
    have residues := (modular_powers_equal_iff n witness left.val right.val children valid).mp
      (by omega)
    exact Fin.ext (by simpa only [Nat.mod_eq_of_lt left.isLt, Nat.mod_eq_of_lt right.isLt] using residues)
  have onto : Function.Surjective index := Finite.injective_iff_surjective.mp injective
  obtain ⟨exponent, found⟩ := onto ⟨residue - 1, by omega⟩
  have foundValue : powMod witness exponent.val n - 1 = residue - 1 := congrArg Fin.val found
  have bounds := nonzero_power_bounds n witness exponent.val children valid
  refine ⟨exponent, by omega, fun other equals => injective ?_⟩
  apply Fin.ext
  change powMod witness other.val n - 1 = powMod witness exponent.val n - 1
  omega

theorem affine_residue_fiber_card (n witness offset coefficient target : Nat)
    (children : List Certificate) (valid : validate (.node n witness children) = true) :
    Nat.card {coordinate : Fin (n - 1) //
        powMod witness (offset + coefficient * coordinate.val) n = powMod witness target n} =
      if (Nat.gcd (n - 1) coefficient : Int) ∣ (target : Int) - offset
      then Nat.gcd (n - 1) coefficient else 0 := by
  have prime : n.Prime := validate_sound _ valid
  have : Fact n.Prime := ⟨prime⟩
  have order := checked_order n witness children valid
  have unit : IsUnit (witness : ZMod n) :=
    (orderOf_pos_iff.mp (by
      rw [order]
      exact Nat.sub_pos_of_lt prime.one_lt)).isUnit
  let generator : (ZMod n)ˣ := Units.mk0 _ unit.ne_zero
  have generatorOrder : orderOf generator = n - 1 :=
    (orderOf_units (y := generator)).symm.trans order
  let point : Additive (ZMod n)ˣ := Additive.ofMul generator
  have pointOrder : addOrderOf point = n - 1 := generatorOrder
  have powersCorrespond (left right : Nat) :
      powMod witness left n = powMod witness right n ↔ generator ^ left = generator ^ right := by
    rw [modular_powers_equal_iff n witness left right children valid, pow_inj_mod, generatorOrder]
  have pointEquation (coordinate : Nat) :
      powMod witness (offset + coefficient * coordinate) n = powMod witness target n ↔
        offset • point + coefficient • (coordinate • point) = target • point := by
    rw [powersCorrespond]
    change generator ^ (offset + coefficient * coordinate) = generator ^ target ↔
      generator ^ offset * (generator ^ coordinate) ^ coefficient = generator ^ target
    rw [pow_add, ← pow_mul, Nat.mul_comm coefficient coordinate]
  have exactCount := CyclicAffineFibers.point_equation_card point offset coefficient target
  rw [pointOrder] at exactCount
  exact (Nat.card_congr (Equiv.subtypeEquivRight
    (fun coordinate : Fin (n - 1) => pointEquation coordinate.val))).trans exactCount

theorem constructed_order_iff (n : Nat) : n.Prime ↔
    ∃ witness children, (PrattConstruct.generate n).certificate = some (.node n witness children) ∧
      validate (.node n witness children) = true ∧ orderOf (witness : ZMod n) = n - 1 := by
  constructor
  · intro prime
    obtain ⟨tree, produced, label, valid, _, _⟩ :=
      (PrattConstruct.prime_construction_bound n).mp prime
    cases tree with
    | node candidate witness children =>
      change candidate = n at label
      subst candidate
      exact ⟨witness, children, produced, valid, checked_order n witness children valid⟩
  · rintro ⟨witness, children, _, valid, _⟩
    exact validate_sound (.node n witness children) valid

end Cryptopals.PrattResidueOrder
