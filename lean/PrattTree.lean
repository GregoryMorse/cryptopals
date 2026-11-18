import ModularArithmetic
import Mathlib.NumberTheory.LucasPrimality
import Mathlib.Data.List.Prime
import Mathlib.Data.Nat.Log

set_option autoImplicit false

/-! Recursive data certificates for Lucas primality. Verification uses the
existing square-and-multiply modular arithmetic. An accepted certificate
certifies every child label as prime. -/
namespace Cryptopals.PrattTree

open ModularArithmetic

inductive Certificate where
  | node (prime witness : Nat) (children : List Certificate)

def value : Certificate → Nat
  | .node prime _ _ => prime

def localCheck (n witness : Nat) (factors : List Nat) : Bool :=
  decide (2 ≤ n ∧ witness < n ∧ factors.prod = n - 1) &&
    (decide (powMod witness (n - 1) n = 1) &&
      factors.all (fun q => decide (powMod witness ((n - 1) / q) n ≠ 1)))

theorem local_check_iff (n witness : Nat) (factors : List Nat) :
    localCheck n witness factors = true ↔
      2 ≤ n ∧ witness < n ∧ factors.prod = n - 1 ∧
        powMod witness (n - 1) n = 1 ∧
        ∀ q ∈ factors, powMod witness ((n - 1) / q) n ≠ 1 := by
  simp only [localCheck, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
  tauto

def validate (tree : Certificate) : Bool :=
  match tree with
  | .node n witness children =>
    localCheck n witness (children.map value) &&
      children.attach.all (fun child => validate child.val)
termination_by sizeOf tree
decreasing_by
  have smaller := List.sizeOf_lt_of_mem child.property
  simp_wf
  omega

theorem validate_node_iff (n witness : Nat) (children : List Certificate) :
    validate (.node n witness children) = true ↔
      localCheck n witness (children.map value) = true ∧
        ∀ child ∈ children, validate child = true := by
  rw [validate, Bool.and_eq_true, List.all_eq_true]
  constructor
  · rintro ⟨localValid, recursively⟩
    exact ⟨localValid, fun child member => recursively ⟨child, member⟩ (by simp)⟩
  · rintro ⟨localValid, recursively⟩
    exact ⟨localValid, fun child _ => recursively child.val child.property⟩

theorem residue_test_iff (n witness exponent : Nat) (large : 2 ≤ n) :
    powMod witness exponent n = 1 ↔ (witness : ZMod n) ^ exponent = 1 := by
  have : NeZero n := ⟨by omega⟩
  have represented : ((witness : ZMod n) ^ exponent).val = powMod witness exponent n := by
    rw [← Nat.cast_pow, ZMod.val_natCast, powMod_eq]
  have one : (1 : ZMod n).val = 1 := by
    simpa using (ZMod.val_natCast_of_lt (a := 1) (by omega : 1 < n))
  constructor
  · intro test
    apply ZMod.val_injective
    rw [represented, test, one]
  · intro test
    rw [← represented, test, one]

theorem validate_sound (tree : Certificate) (accepted : validate tree = true) :
    (value tree).Prime := by
  cases tree with
  | node n witness children =>
    obtain ⟨localValid, descends⟩ := (validate_node_iff n witness children).mp accepted
    obtain ⟨large, _, product, full, lower⟩ :=
      (local_check_iff n witness (children.map value)).mp localValid
    have childPrimes : ∀ q ∈ children.map value, q.Prime := by
      intro q member
      obtain ⟨child, inside, rfl⟩ := List.mem_map.mp member
      exact validate_sound child (descends child inside)
    change n.Prime
    apply lucas_primality n (witness : ZMod n) ((residue_test_iff n witness (n - 1) large).mp full)
    intro q prime divides
    have member : q ∈ children.map value :=
      mem_list_primes_of_dvd_prod prime.prime (fun r inside => (childPrimes r inside).prime)
        (product.symm ▸ divides)
    exact (not_congr (residue_test_iff n witness ((n - 1) / q) large)).mp (lower q member)
termination_by sizeOf tree
decreasing_by
  have smaller := List.sizeOf_lt_of_mem inside
  subst tree
  simp_wf
  omega

private theorem realize_factors (factors : List Nat)
    (representable : ∀ q ∈ factors, ∃ tree, value tree = q ∧ validate tree = true) :
    ∃ children : List Certificate, children.map value = factors ∧
      ∀ child ∈ children, validate child = true := by
  induction factors with
  | nil => exact ⟨[], rfl, by simp⟩
  | cons q tail ih =>
    obtain ⟨head, label, checked⟩ := representable q List.mem_cons_self
    obtain ⟨children, labels, accepted⟩ :=
      ih (fun p member => representable p (List.mem_cons_of_mem _ member))
    refine ⟨head :: children, by simp [label, labels], ?_⟩
    intro child member
    rcases List.mem_cons.mp member with rfl | inside
    · exact checked
    · exact accepted child inside

theorem certificate_exists (n : Nat) (prime : n.Prime) :
    ∃ tree, value tree = n ∧ validate tree = true := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    let factors := (n - 1).primeFactorsList
    have positive : 0 < n - 1 := Nat.sub_pos_of_lt prime.one_lt
    have representable : ∀ q ∈ factors, ∃ tree, value tree = q ∧ validate tree = true := by
      intro q member
      have divides := Nat.dvd_of_mem_primeFactorsList member
      have smaller : q < n := (Nat.le_of_dvd positive divides).trans_lt (by omega)
      exact ih q smaller (Nat.prime_of_mem_primeFactorsList member)
    obtain ⟨children, labels, accepted⟩ := realize_factors factors representable
    obtain ⟨a, full, lower⟩ := reverse_lucas_primality n prime
    have : NeZero n := ⟨prime.ne_zero⟩
    let witness := a.val
    have canonical : witness < n := ZMod.val_lt a
    have lift : (witness : ZMod n) = a := ZMod.natCast_zmod_val a
    have product : factors.prod = n - 1 := Nat.prod_primeFactorsList positive.ne'
    refine ⟨.node n witness children, rfl, (validate_node_iff n witness children).mpr ⟨?_, accepted⟩⟩
    rw [labels, local_check_iff]
    refine ⟨prime.two_le, canonical, product, ?_, ?_⟩
    · apply (residue_test_iff n witness (n - 1) prime.two_le).mpr
      simpa only [lift] using full
    · intro q member
      apply (not_congr (residue_test_iff n witness ((n - 1) / q) prime.two_le)).mpr
      rw [lift]
      exact lower q (Nat.prime_of_mem_primeFactorsList member) (Nat.dvd_of_mem_primeFactorsList member)

def nodeCount (tree : Certificate) : Nat :=
  match tree with
  | .node _ _ children =>
    1 + (children.attach.map (fun child => nodeCount child.val)).sum
termination_by sizeOf tree
decreasing_by
  have smaller := List.sizeOf_lt_of_mem child.property
  simp_wf
  omega

/-- One full-period check per node and one additional check per listed
factor, with the child costs counted recursively. -/
def powerChecks (tree : Certificate) : Nat :=
  match tree with
  | .node _ _ children =>
    1 + children.length + (children.attach.map (fun child => powerChecks child.val)).sum
termination_by sizeOf tree
decreasing_by
  have smaller := List.sizeOf_lt_of_mem child.property
  simp_wf
  omega

private theorem sum_with_edges (children : List Certificate)
    (locally : ∀ child ∈ children, powerChecks child + 1 = 2 * nodeCount child) :
    (children.map powerChecks).sum + children.length = 2 * (children.map nodeCount).sum := by
  induction children with
  | nil => rfl
  | cons head tail ih =>
    have first := locally head List.mem_cons_self
    have later := ih (fun child member => locally child (List.mem_cons_of_mem _ member))
    simp only [List.map_cons, List.sum_cons, List.length_cons]
    omega

theorem power_checks_eq (tree : Certificate) : powerChecks tree + 1 = 2 * nodeCount tree := by
  cases tree with
  | node n witness children =>
    have each : ∀ child ∈ children, powerChecks child + 1 = 2 * nodeCount child := by
      intro child member
      exact power_checks_eq child
    have totals := sum_with_edges children each
    simp only [powerChecks, nodeCount, List.attach_map_val]
    omega
termination_by sizeOf tree
decreasing_by
  have smaller := List.sizeOf_lt_of_mem member
  simp_wf
  omega

theorem child_halves_difference {p q : Nat} (prime : p.Prime) (factorPrime : q.Prime)
    (divides : q ∣ p - 1) : 2 * (q - 1) ≤ p - 1 := by
  obtain ⟨cofactor, exactProduct⟩ := divides
  have large := prime.one_lt
  have divisorLarge := factorPrime.two_le
  have cofactorPositive : 0 < cofactor := by
    by_contra! none
    have zero : cofactor = 0 := by omega
    simp only [zero, Nat.mul_zero] at exactProduct
    omega
  by_cases unit : cofactor = 1
  · have equal : p - 1 = q := by simpa only [unit, Nat.mul_one] using exactProduct
    rcases factorPrime.eq_two_or_odd with trivial | oddFactor
    · omega
    · have oddPrime := prime.eq_two_or_odd.resolve_left (by omega : p ≠ 2)
      omega
  · have multiple : q * 2 ≤ q * cofactor := Nat.mul_le_mul_left _ (by omega)
    omega

private theorem sum_binary_logs (values : List Nat) (positive : ∀ n ∈ values, 0 < n) :
    (values.map (Nat.log 2)).sum ≤ Nat.log 2 values.prod := by
  apply Nat.le_log_of_pow_le (by decide : 1 < (2 : Nat))
  induction values with
  | nil => rfl
  | cons head tail ih =>
    rw [List.map_cons, List.sum_cons, List.prod_cons, Nat.pow_add]
    exact Nat.mul_le_mul (Nat.pow_log_le_self 2 (positive head List.mem_cons_self).ne')
      (ih (fun n member => positive n (List.mem_cons_of_mem _ member)))

private theorem sum_bounded {α : Type*} (values : List α) (count weight : α → Nat) (height : Nat)
    (localBound : ∀ item ∈ values, count item ≤ height * weight item) :
    (values.map count).sum ≤ height * (values.map weight).sum := by
  induction values with
  | nil => simp
  | cons head tail ih =>
    rw [List.map_cons, List.sum_cons, List.map_cons, List.sum_cons, Nat.mul_add]
    exact Nat.add_le_add (localBound head List.mem_cons_self)
      (ih (fun item member => localBound item (List.mem_cons_of_mem _ member)))

def nodeBudget (n : Nat) : Nat :=
  (Nat.log 2 (n - 1) + 1) * Nat.log 2 n

theorem node_count_bound (tree : Certificate) (accepted : validate tree = true) :
    nodeCount tree ≤ nodeBudget (value tree) := by
  cases tree with
  | node n witness children =>
    let height := Nat.log 2 (n - 1)
    let rootWeight := Nat.log 2 n
    have prime : n.Prime := validate_sound (.node n witness children) accepted
    have nonzero : 0 < n - 1 := Nat.sub_pos_of_lt prime.one_lt
    obtain ⟨localValid, acceptedChildren⟩ := (validate_node_iff n witness children).mp accepted
    have order := ((local_check_iff n witness (children.map value)).mp localValid).2.2.1
    have childBound : ∀ child ∈ children, nodeCount child ≤ height * Nat.log 2 (value child) := by
      intro child member
      have passed := acceptedChildren child member
      have childPrime := validate_sound child passed
      have childMember : value child ∈ children.map value := List.mem_map.mpr ⟨child, member, rfl⟩
      have divides : value child ∣ n - 1 := order ▸ List.dvd_prod childMember
      have less := child_halves_difference prime childPrime divides
      have childPositive : 0 < value child - 1 := Nat.sub_pos_of_lt childPrime.one_lt
      have step : Nat.log 2 (value child - 1) + 1 ≤ height := by
        apply Nat.le_log_of_pow_le (by decide : 1 < (2 : Nat))
        rw [Nat.pow_succ, Nat.mul_comm]
        exact (Nat.mul_le_mul_left _ (Nat.pow_log_le_self 2 childPositive.ne')).trans less
      exact (node_count_bound child passed).trans (Nat.mul_le_mul_right _ step)
    have factorPositive : ∀ q ∈ children.map value, 0 < q := by
      intro q member
      obtain ⟨child, inside, rfl⟩ := List.mem_map.mp member
      exact (validate_sound child (acceptedChildren child inside)).pos
    have weights : (children.map (fun child => Nat.log 2 (value child))).sum ≤ rootWeight := by
      have logs := sum_binary_logs (children.map value) factorPositive
      rw [order, List.map_map] at logs
      exact logs.trans (Nat.log_mono_right (Nat.sub_le n 1))
    have summed : (children.map nodeCount).sum ≤ height * rootWeight :=
      (sum_bounded children nodeCount (fun child => Nat.log 2 (value child)) height childBound).trans
        (Nat.mul_le_mul_left _ weights)
    have one : 1 ≤ rootWeight := Nat.le_log_of_pow_le (by decide : 1 < (2 : Nat)) prime.two_le
    rw [nodeCount]
    simp only [List.attach_map_val]
    change 1 + (children.map nodeCount).sum ≤ (height + 1) * rootWeight
    rw [Nat.add_mul, Nat.one_mul]
    omega
termination_by sizeOf tree
decreasing_by
  have smaller := List.sizeOf_lt_of_mem member
  subst tree
  simp_wf
  omega

theorem bounded_certificate_iff (n : Nat) :
    n.Prime ↔ ∃ tree, value tree = n ∧ validate tree = true ∧
      nodeCount tree ≤ nodeBudget n ∧ powerChecks tree + 1 ≤ 2 * nodeBudget n := by
  constructor
  · intro prime
    obtain ⟨tree, label, accepted⟩ := certificate_exists n prime
    have bound := node_count_bound tree accepted
    rw [label] at bound
    exact ⟨tree, label, accepted, bound, (power_checks_eq tree).trans_le (Nat.mul_le_mul_left _ bound)⟩
  · rintro ⟨tree, label, accepted, _, _⟩
    exact label ▸ validate_sound tree accepted

end Cryptopals.PrattTree
