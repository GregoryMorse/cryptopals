import PrattTree
import Mathlib.Data.Nat.Factorization.Basic
import Mathlib.FieldTheory.Finite.Basic

set_option autoImplicit false
set_option Elab.async false

/-! Pocklington's criterion using a certified partial factor of the
predecessor. Different prime factors may use different witnesses.
The verifier reuses the checked modular power and Pratt subcertificates. -/
namespace Cryptopals.PartialFactorPrimality

open ModularArithmetic (powMod powMod_eq)

theorem valuation_of_excluded_quotient {period order q : Nat}
    (periodPositive : 0 < period) (orderNonzero : order ≠ 0) (orderDivides : order ∣ period)
    (prime : q.Prime) (qDivides : q ∣ period) (excluded : ¬ order ∣ period / q) :
    order.factorization q = period.factorization q := by
  have le := (Nat.factorization_le_iff_dvd orderNonzero periodPositive.ne').mpr orderDivides
  apply le_antisymm (le q)
  by_contra! smaller
  have quotientPositive : 0 < period / q := Nat.div_pos (Nat.le_of_dvd periodPositive qDivides) prime.pos
  apply excluded ((Nat.factorization_le_iff_dvd orderNonzero quotientPositive.ne').mp ?_)
  intro p
  rw [Nat.factorization_div qDivides, Finsupp.tsub_apply, prime.factorization, Finsupp.single_apply]
  by_cases same : q = p
  · subst p
    simp only [ite_true]
    omega
  · simpa [same, Ne.symm same] using le p

private theorem reduced_power_cast {n p : Nat} (divides : p ∣ n) (a e : Nat) :
    (powMod a e n : ZMod p) = (a : ZMod p) ^ e := by
  rw [powMod_eq, ← Nat.cast_pow, ZMod.natCast_eq_natCast_iff]
  exact Nat.mod_mod_of_dvd _ divides

theorem shifted_residue_coprime_iff {n p : Nat} (positive : 0 < n)
    (prime : p.Prime) (divides : p ∣ n) (a e : Nat) :
    (powMod a e n + (n - 1)).Coprime p ↔ (a : ZMod p) ^ e ≠ 1 := by
  rw [Nat.coprime_comm, prime.coprime_iff_not_dvd, ← ZMod.natCast_eq_zero_iff]
  have castN : (n : ZMod p) = 0 := (ZMod.natCast_eq_zero_iff n p).mpr divides
  rw [Nat.cast_add, Nat.cast_sub positive, castN, Nat.cast_one, zero_sub,
    reduced_power_cast divides, ← sub_eq_add_neg, sub_eq_zero]

def Witness (n q a : Nat) : Prop :=
  powMod a (n - 1) n = 1 ∧ (powMod a ((n - 1) / q) n + (n - 1)).Coprime n

instance (n q a : Nat) : Decidable (Witness n q a) := by
  unfold Witness
  infer_instance

theorem witness_valuation {n p q a : Nat} (large : 1 < n)
    (divisorPrime : p.Prime) (pDivides : p ∣ n)
    (factorPrime : q.Prime) (qDivides : q ∣ n - 1) (witness : Witness n q a) :
    (n - 1).factorization q ≤ (p - 1).factorization q := by
  have : Fact p.Prime := ⟨divisorPrime⟩
  have first : (a : ZMod p) ^ (n - 1) = 1 := by
    rw [← reduced_power_cast pDivides, witness.1, Nat.cast_one]
  have baseNonzero : (a : ZMod p) ≠ 0 := by
    intro zero
    rw [zero, zero_pow (by omega)] at first
    exact zero_ne_one first
  have lower : (a : ZMod p) ^ ((n - 1) / q) ≠ 1 :=
    (shifted_residue_coprime_iff (by omega) divisorPrime pDivides a _).mp
      (witness.2.of_dvd_right pDivides)
  let order := orderOf (a : ZMod p)
  have orderDivides : order ∣ n - 1 := orderOf_dvd_of_pow_eq_one first
  have orderNonzero : order ≠ 0 := by
    intro zero
    rw [zero, zero_dvd_iff] at orderDivides
    omega
  have excluded : ¬ order ∣ (n - 1) / q :=
    fun divides => lower (orderOf_dvd_iff_pow_eq_one.mp divides)
  have exactValuation := valuation_of_excluded_quotient (by omega : 0 < n - 1)
    orderNonzero orderDivides factorPrime qDivides excluded
  have inGroup : order ∣ p - 1 := ZMod.orderOf_dvd_card_sub_one baseNonzero
  have periodNonzero : p - 1 ≠ 0 := by have := divisorPrime.one_lt; omega
  rw [← exactValuation]
  exact (Nat.factorization_le_iff_dvd orderNonzero periodNonzero).mpr inGroup q

theorem partial_factor_divides_prime_predecessor {n factor p : Nat}
    (large : 1 < n) (factorDivides : factor ∣ n - 1) (prime : p.Prime) (pDivides : p ∣ n)
    (witnesses : ∀ q, q.Prime → q ∣ factor → ∃ a, Witness n q a) :
    factor ∣ p - 1 := by
  have factorNonzero : factor ≠ 0 := by
    intro zero
    rw [zero, zero_dvd_iff] at factorDivides
    omega
  have primePeriod : p - 1 ≠ 0 := by have := prime.one_lt; omega
  apply (Nat.factorization_le_iff_dvd factorNonzero primePeriod).mp
  intro q
  by_cases zero : factor.factorization q = 0
  · rw [zero]
    exact Nat.zero_le _
  · have useful := mt (Nat.factorization_eq_zero_iff factor q).mpr zero
    push Not at useful
    obtain ⟨factorPrime, qDivides, _⟩ := useful
    obtain ⟨a, witness⟩ := witnesses q factorPrime qDivides
    have initial := (Nat.factorization_le_iff_dvd factorNonzero (by omega)).mpr factorDivides q
    exact initial.trans (witness_valuation large prime pDivides factorPrime (qDivides.trans factorDivides) witness)

theorem prime_of_partial_factor {n factor : Nat} (large : 1 < n) (factorDivides : factor ∣ n - 1)
    (threshold : n < factor ^ 2)
    (witnesses : ∀ q, q.Prime → q ∣ factor → ∃ a, Witness n q a) : n.Prime := by
  by_contra composite
  have minPrime : n.minFac.Prime := Nat.minFac_prime (by omega)
  have minPeriod : 0 < n.minFac - 1 := by have := minPrime.one_lt; omega
  have against := partial_factor_divides_prime_predecessor large factorDivides minPrime (Nat.minFac_dvd n) witnesses
  have bound : factor ≤ n.minFac := (Nat.le_of_dvd minPeriod against).trans (Nat.sub_le _ _)
  have squared : factor ^ 2 ≤ n.minFac ^ 2 := Nat.pow_le_pow_left bound 2
  exact (not_lt_of_ge (squared.trans (Nat.minFac_sq_le_self (by omega) composite))) threshold

theorem prime_has_uniform_witness {n : Nat} (prime : n.Prime) :
    ∃ a < n, ∀ q, q.Prime → q ∣ n - 1 → Witness n q a := by
  obtain ⟨root, first, lower⟩ := reverse_lucas_primality n prime
  have : NeZero n := ⟨prime.ne_zero⟩
  refine ⟨root.val, ZMod.val_lt root, fun q factorPrime divides => ⟨?_, ?_⟩⟩
  · exact (PrattTree.residue_test_iff n root.val _ prime.two_le).mpr (by simpa using first)
  · exact (shifted_residue_coprime_iff prime.pos prime (dvd_refl n) root.val _).mpr
      (by simpa using lower q factorPrime divides)

structure FactorRow where
  tree : PrattTree.Certificate
  exponent : Nat
  base : Nat

def FactorRow.power (row : FactorRow) : Nat := PrattTree.value row.tree ^ row.exponent

def rowCheck (n : Nat) (row : FactorRow) : Bool :=
  PrattTree.validate row.tree &&
    decide (0 < row.exponent ∧ row.base < n ∧ Witness n (PrattTree.value row.tree) row.base)

def check (n : Nat) (rows : List FactorRow) : Bool :=
  let factor := (rows.map FactorRow.power).prod
  decide (n = 2) || (decide (2 < n ∧ factor ∣ n - 1 ∧ n < factor ^ 2) && rows.all (rowCheck n))

theorem check_sound {n : Nat} (rows : List FactorRow) (accepted : check n rows = true) : n.Prime := by
  simp only [check, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at accepted
  rcases accepted with rfl | ⟨⟨large, factorDivides, threshold⟩, localChecks⟩
  · exact Nat.prime_two
  · refine prime_of_partial_factor (by omega) factorDivides threshold ?_
    intro q prime divides
    obtain ⟨power, inPowers, qPower⟩ := (Prime.dvd_prod_iff (Nat.prime_iff.mp prime)).mp divides
    obtain ⟨row, inRows, rfl⟩ := List.mem_map.mp inPowers
    have checked := localChecks row inRows
    simp only [rowCheck, Bool.and_eq_true, decide_eq_true_eq] at checked
    have rowPrime := PrattTree.validate_sound row.tree checked.1
    have factor := prime.dvd_of_dvd_pow qPower
    have same : q = PrattTree.value row.tree := (Nat.dvd_prime_two_le rowPrime prime.two_le).mp factor
    exact ⟨row.base, by simpa only [same] using checked.2.2.2⟩

theorem certificate_exists_of_prime {n : Nat} (prime : n.Prime) :
    ∃ rows, check n rows = true := by
  by_cases two : n = 2
  · exact ⟨[], by simp [check, two]⟩
  have twoLe := prime.two_le
  have large : 2 < n := by omega
  obtain ⟨tree, label, accepted⟩ := PrattTree.certificate_exists n prime
  cases tree with
  | node value root children =>
    change value = n at label
    subst value
    obtain ⟨localValid, childrenValid⟩ := (PrattTree.validate_node_iff n root children).mp accepted
    obtain ⟨_, _, product, _, _⟩ := (PrattTree.local_check_iff n root (children.map PrattTree.value)).mp localValid
    obtain ⟨base, bounded, witnesses⟩ := prime_has_uniform_witness prime
    let rows := children.map (fun child => (⟨child, 1, base⟩ : FactorRow))
    have powers : rows.map FactorRow.power = children.map PrattTree.value := by
      simp [rows, FactorRow.power, List.map_map, Function.comp_def]
    have grows : n < (n - 1) + (n - 1) := by omega
    have doublyBounded : (n - 1) + (n - 1) ≤ (n - 1) ^ 2 := by
      simpa only [two_mul, pow_two] using Nat.mul_le_mul_right (n - 1) (by omega : 2 ≤ n - 1)
    refine ⟨rows, ?_⟩
    simp only [check, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
    refine Or.inr ⟨⟨large, ?_, ?_⟩, ?_⟩
    · rw [powers, product]
    · rw [powers, product]
      exact grows.trans_le doublyBounded
    · intro row member
      obtain ⟨child, inChildren, rfl⟩ := List.mem_map.mp member
      have valid := childrenValid child inChildren
      have labelPrime := PrattTree.validate_sound child valid
      have divides : PrattTree.value child ∣ n - 1 := by
        rw [← product]
        exact List.dvd_prod (List.mem_map.mpr ⟨child, inChildren, rfl⟩)
      simp only [rowCheck, Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨valid, by decide, bounded, witnesses _ labelPrime divides⟩

theorem prime_iff_certificate (n : Nat) : n.Prime ↔ ∃ rows, check n rows = true :=
  ⟨certificate_exists_of_prime, fun ⟨rows, accepted⟩ => check_sound rows accepted⟩

end Cryptopals.PartialFactorPrimality
