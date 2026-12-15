import RSAEntry
import CheckIntervalWorkspace

/-!
Two evaluations of the same Bézout coefficient. The signed iterative
loop and the recursive pair of coefficients have different work and
space requirements. Both receive arbitrary width-bounded inputs.
-/

set_option autoImplicit false

namespace Cryptopals.IntegerEuclid

open EuclideanWorkBound EuclidCoefficientInvariant EuclidInverseTrace
open EuclidInverseWork IntervalWorkspace IntervalPrimitives
open RSA (extendedGcd)

variable {a b bits w : ℕ}

/-- Transport arbitrary signed starting values through the two recurrences.
    The second return value of the loop is this exact linear combination. -/
theorem combination (a b : ℕ) (u v : ℤ) :
    (SubgroupArithmetic57.inverseLoop a b u v).2 =
      u * (extendedGcd a b).2.1 + v * (extendedGcd a b).2.2 := by
  induction b using Nat.strongRecOn generalizing a u v with
  | ind b ih =>
    by_cases zero : b = 0
    · subst b
      simp [SubgroupArithmetic57.inverseLoop,extendedGcd]
    rw [SubgroupArithmetic57.inverseLoop,dite_eq_right zero,
      extendedGcd,dite_eq_right zero]
    dsimp only
    rw [ih (a%b) (Nat.mod_lt _ (by omega))]
    ring

/-- Reducing the first operand leaves its coefficient unchanged.
    This includes zero residues and unequal input widths. -/
theorem reduced (a b : ℕ) (pos : 0 < b) :
    (extendedGcd (a%b) b).2.1 = (extendedGcd a b).2.1 := by
  conv => lhs; rw [extendedGcd,dite_eq_right pos.ne',Nat.mod_mod]
  conv => rhs; rw [extendedGcd,dite_eq_right pos.ne']

theorem loop_agreement (a b : ℕ) (pos : 0 < b) :
    (terminal (initial a b)).oldS = (extendedGcd a b).2.1 ∧
    (terminal (initial a b)).oldR = Nat.gcd a b := by
  have pair := terminal_refines (initial a b)
  have coeff := congrArg Prod.snd pair
  dsimp only [initial] at coeff
  rw [combination,reduced a b pos] at coeff
  have gcd := congrArg Prod.fst pair
  dsimp only [initial] at gcd
  rw [SubgroupArithmetic57.inverse_loop_gcd,
    ← Nat.gcd_rec b a,Nat.gcd_comm b a] at gcd
  exact ⟨by simpa [initial] using coeff,gcd⟩

/-- The wrapper includes the initial reduction. It suffices for *both*
    operands to fit. Requiring the first to be smaller than the second
    would exclude valid calls. -/
theorem iterative_price (pos : 0 < b) (ha : a < 2^bits) (hb : b < 2^bits) :
    wrapperCost a b ≤ inverseBudget bits := by
  have first := division_charge_bound a b bits ha hb
  have result := (terminal_valid b _ (initial_valid a b pos)).oldSBound
  have last := division_charge_bound (terminal (initial a b)).oldS.natAbs b bits
    (result.trans_lt hb) hb
  have middle := initial_cost a b bits pos hb
  have size := Nat.size_le.2 hb
  unfold wrapperCost inverseBudget
  omega

/-- Bounds for the pair returned during recursive unwinding. The max
    with one is needed when either operand vanishes. -/
theorem coefficients (a b : ℕ) :
    (extendedGcd a b).2.1.natAbs ≤ max 1 b ∧
    (extendedGcd a b).2.2.natAbs ≤ max 1 a := by
  induction b using Nat.strongRecOn generalizing a with
  | ind b ih =>
    by_cases zero : b = 0
    · subst b
      simp [extendedGcd]
    have pos : 0 < b := by omega
    obtain ⟨first,second⟩ := ih (a%b) (Nat.mod_lt _ pos) b
    rw [extendedGcd,dite_eq_right zero]
    dsimp only
    refine ⟨second,?_⟩
    by_cases exactDiv : a%b = 0
    · rw [exactDiv,extendedGcd]
      simp
    have product := Nat.mul_le_mul_left (a/b) (show (extendedGcd b (a%b)).2.2.natAbs ≤ b by omega)
    refine (Int.natAbs_sub_le _ _).trans ?_
    rw [Int.natAbs_mul,Int.natAbs_natCast]
    have split := Nat.div_add_mod a b
    rw [Nat.mul_comm b (a/b)] at split
    omega

/-- The update product is bounded before any subtraction. -/
theorem temporary (a b : ℕ) (pos : 0 < b) :
    (((a/b : ℕ) : ℤ) * (extendedGcd b (a%b)).2.2).natAbs ≤ a := by
  rw [Int.natAbs_mul,Int.natAbs_natCast]
  have bound := (coefficients b (a%b)).2
  exact (Nat.mul_le_mul_left (a/b) (show (extendedGcd b (a%b)).2.2.natAbs ≤ b by omega)).trans
    (Nat.div_mul_le_self a b)

/-- Descending consumes a remainder and a quotient. The signed multiply
    and subtract are performed on return. A zero divisor only needs a test. -/
def pairCost (w a b : ℕ) : ℕ :=
  if _zero : b = 0 then w else fee w 2 1 2 + pairCost w b (a%b)
termination_by b
decreasing_by exact Nat.mod_lt _ (Nat.pos_of_ne_zero _zero)

theorem exact_price (w a b : ℕ) : pairCost w a b = steps a b * fee w 2 1 2 + w := by
  induction b using Nat.strongRecOn generalizing a with
  | ind b ih =>
    by_cases zero : b = 0
    · subst b
      simp [pairCost,steps_zero]
    rw [pairCost,dite_eq_right zero,ih (a%b) (Nat.mod_lt _ (by omega)),
      steps_next a b zero,Nat.succ_mul]
    omega

def price (w a b : ℕ) := pairCost w a b + fee w 1 0 1
def ceiling (w bits : ℕ) := (2*bits+1)*fee w 2 1 2 + w + fee w 1 0 1

theorem recursive_price (a w : ℕ) (hb : b < 2^bits) : price w a b ≤ ceiling w bits := by
  unfold price ceiling
  rw [exact_price]
  exact Nat.add_le_add (Nat.add_le_add
    (Nat.mul_le_mul_right _ (steps_binary_bound a b bits hb)) le_rfl) le_rfl

/-- The outstanding quotients are in return order. -/
inductive Pending (a b : ℕ) : ℕ → ℕ → List ℕ → Prop
  | start : Pending a b a b []
  | next {i j : ℕ} {xs : List ℕ} (prev : Pending a b i j xs) (pos : 0 < j) :
      Pending a b j (i%j) (i/j :: xs)

def restore : List ℕ → (ℕ × ℤ × ℤ) → (ℕ × ℤ × ℤ)
  | [],pair => pair
  | q::qs,(g,x,y) => restore qs (g,y,x-(q : ℤ)*y)

variable {i j : ℕ} {xs : List ℕ}

theorem restore_pair (path : Pending a b i j xs) :
    restore xs (extendedGcd i j) = extendedGcd a b := by
  induction path with
  | start => rfl
  | @next i j xs prev pos ih =>
    rw [extendedGcd,dite_eq_right pos.ne'] at ih
    exact ih

theorem pending_bounds (ha : a < 2^bits) (hb : b < 2^bits)
    (path : Pending a b i j xs) :
    i < 2^bits ∧ j < 2^bits ∧ IntervalWorkspace.Small bits xs ∧
      xs.length + steps i j = steps a b := by
  induction path with
  | start => exact ⟨ha,hb,by simp [IntervalWorkspace.Small],by simp⟩
  | @next i j xs prev pos ih =>
    obtain ⟨hi,hj,small,depth⟩ := ih
    rw [steps_next i j pos.ne'] at depth
    refine ⟨hj,(Nat.mod_lt i pos).trans hj,?_,by rw [List.length_cons]; omega⟩
    intro x member
    rcases List.mem_cons.mp member with rfl|tail
    · exact (Nat.div_le_self _ _).trans_lt hi
    · exact small _ tail

def stackBits (bits : ℕ) := 1+(2*bits+1)*bits

theorem stack_price (ha : a < 2^bits) (hb : b < 2^bits)
    (path : Pending a b i j xs) :
    xs.length ≤ 2*bits+1 ∧ digits bits xs < 2^stackBits bits := by
  obtain ⟨_,_,small,length⟩ := pending_bounds ha hb path
  have bound : xs.length ≤ 2*bits+1 := by
    have := steps_binary_bound a b bits hb
    omega
  exact ⟨bound,(digits_bound small).trans_le (Nat.pow_le_pow_right (by decide)
    (Nat.add_le_add_left (Nat.mul_le_mul_right _ bound) _))⟩

/-- All signed fields have one additional sign bit. The product is
    bounded independently of cancellation in the subtraction. -/
theorem signed_fields (room : 0 < bits) (ha : a < 2^bits) (hb : b < 2^bits)
    (path : Pending a b i j xs) :
    let r := extendedGcd i j
    r.1 < 2^bits ∧ r.2.1.natAbs < 2^bits ∧ r.2.2.natAbs < 2^bits ∧
    (0 < j → i/j < 2^bits ∧
      (((i/j : ℕ) : ℤ) * (extendedGcd j (i%j)).2.2).natAbs < 2^bits) := by
  obtain ⟨hi,hj,_,_⟩ := pending_bounds ha hb path
  have one : 1 < 2^bits := by
    exact Nat.pow_le_pow_right (by decide : 0 < 2) room
  have gcd : (extendedGcd i j).1 < 2^bits := by
    rw [(RSA.extended_gcd_correct _ _).1]
    by_cases zero : j = 0
    · simpa [zero] using hi
    · exact (Nat.le_of_dvd (Nat.pos_of_ne_zero zero) (Nat.gcd_dvd_right i j)).trans_lt hj
  obtain ⟨first,second⟩ := coefficients i j
  exact ⟨gcd,by omega,by omega,
    fun pos => ⟨(Nat.div_le_self _ _).trans_lt hi,(temporary i j pos).trans_lt hi⟩⟩

theorem inverse_agreement (pos : 0 < b) (ha : a < 2^bits) (hb : b < 2^bits) (w : ℕ) :
    (terminal (initial a b)).oldS % (b : ℤ) = RSA.inverse a b ∧
    (RSA.inverse a b).toNat < b ∧
    wrapperCost a b ≤ inverseBudget bits ∧ price w a b ≤ ceiling w bits ∧
    (∀ st ∈ trace (initial a b), Valid b st ∧
      (st.r ≠ 0 → (st.oldR / st.r).size ≤ bits ∧
        (st.oldR / st.r * st.r).size ≤ bits ∧
        (((st.oldR / st.r : ℕ) : ℤ) * st.s).natAbs.size ≤ bits)) := by
  have bounds := RSA.inverse_bounds a b pos
  refine ⟨by rw [(loop_agreement a b pos).1]; rfl,by omega,iterative_price pos ha hb,
    recursive_price a w hb,?_⟩
  intro st member
  have valid := trace_valid b _ (initial_valid a b pos) st member
  exact ⟨valid,temporary_binary_bounds b st valid bits hb⟩

#print axioms combination
#print axioms reduced
#print axioms loop_agreement
#print axioms iterative_price
#print axioms coefficients
#print axioms temporary
#print axioms exact_price
#print axioms recursive_price
#print axioms restore_pair
#print axioms pending_bounds
#print axioms stack_price
#print axioms signed_fields
#print axioms inverse_agreement

end Cryptopals.IntegerEuclid
