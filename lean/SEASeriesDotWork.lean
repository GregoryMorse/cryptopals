import SchoofCrtStepWork

set_option autoImplicit false

/-! Signed, zero-skipping multiply/add accumulators. The product mass
controls every partial sum in any source ordering. Prices include both
zero tests conservatively; a skipped native outer row can only cost less.
No bound on an already-computed intermediate is an input contract. -/
namespace Cryptopals.SEASeriesDotWork

open SchoofCrtStepWork

def mass : List (Int×Int) → Nat
  | [] => 0
  | (a,b)::rest => (a*b).natAbs+mass rest

def total (pairs : List (Int×Int)) : Int := (pairs.map (fun pair => pair.1*pair.2)).sum

structure Report where
  value : Int
  work : Nat
  products : Nat

def run : List (Int×Int) → Int → Report
  | [],incoming => ⟨incoming,1,0⟩
  | (a,b)::rest,incoming =>
      let guards := charge a 0+charge b 0+6
      if a=0 ∨ b=0 then
        let later := run rest incoming
        ⟨later.value,guards+later.work,later.products⟩
      else
        let later := run rest (incoming+a*b)
        ⟨later.value,guards+charge a b+charge incoming (a*b)+6+later.work,later.products+1⟩

def stepBudget (bits : Nat) : Nat := 4*(2*bits+1)^2+12

theorem mass_append (left right : List (Int×Int)) : mass (left++right)=mass left+mass right := by
  induction left with
  | nil => simp only [List.nil_append,mass,Nat.zero_add]
  | cons pair rest ih => rcases pair with ⟨a,b⟩; simp only [List.cons_append,mass,ih,Nat.add_assoc]

theorem total_append (left right : List (Int×Int)) : total (left++right)=total left+total right := by
  simp only [total,List.map_append,List.sum_append]

theorem mass_nonnegative_total (pairs : List (Int×Int)) : (total pairs).natAbs≤mass pairs := by
  induction pairs with
  | nil => simp [total,mass]
  | cons pair rest ih =>
      rcases pair with ⟨a,b⟩
      have triangle := Int.natAbs_add_le (a*b) (total rest)
      change (a*b+total rest).natAbs≤(a*b).natAbs+mass rest
      omega

theorem value_erasure (pairs : List (Int×Int)) (incoming : Int) :
    (run pairs incoming).value=incoming+total pairs := by
  induction pairs generalizing incoming with
  | nil => simp [run,total]
  | cons pair rest ih =>
      rcases pair with ⟨a,b⟩
      rw [run]
      dsimp only
      split
      · rename_i zero
        have product : a*b=0 := by rcases zero with rfl | rfl <;> simp
        simpa only [total,List.map_cons,List.sum_cons,product,zero_add] using ih incoming
      · simpa only [total,List.map_cons,List.sum_cons,Int.add_assoc] using ih (incoming+a*b)

theorem result_bound (pairs : List (Int×Int)) (incoming : Int) :
    (run pairs incoming).value.natAbs ≤ incoming.natAbs+mass pairs := by
  rw [value_erasure]
  exact (Int.natAbs_add_le _ _).trans (Nat.add_le_add_left (mass_nonnegative_total pairs) _)

theorem uniform_mass (pairs : List (Int×Int)) (leftBits rightBits : Nat)
    (bounded : ∀ pair∈pairs, pair.1.natAbs.size≤leftBits ∧ pair.2.natAbs.size≤rightBits) :
    mass pairs≤pairs.length*2^(leftBits+rightBits) := by
  induction pairs with
  | nil => simp [mass]
  | cons pair rest ih =>
      rcases pair with ⟨a,b⟩
      have first := bounded (a,b) List.mem_cons_self
      have product := Nat.size_le.mp (signed_product_bits a b leftBits rightBits first.1 first.2)
      have later := ih (fun pair member => bounded pair (List.mem_cons_of_mem _ member))
      simp only [mass,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem uniform_envelope (pairs : List (Int×Int)) (leftBits rightBits capacity : Nat)
    (fits : pairs.length≤capacity)
    (bounded : ∀ pair∈pairs, pair.1.natAbs.size≤leftBits ∧ pair.2.natAbs.size≤rightBits) :
    mass pairs<2^(leftBits+rightBits+capacity.size) := by
  have massBound := uniform_mass pairs leftBits rightBits bounded
  have cap : capacity<2^capacity.size := Nat.size_le.mp (Nat.le_refl _)
  rw [pow_add]
  exact massBound.trans_lt (lt_of_le_of_lt (Nat.mul_le_mul_right _ fits)
    (by simpa only [Nat.mul_comm] using Nat.mul_lt_mul_of_pos_left cap (Nat.two_pow_pos (leftBits+rightBits))))

theorem complete_cost (pairs : List (Int×Int)) (incoming : Int) (bits : Nat)
    (operands : ∀ pair∈pairs, pair.1.natAbs.size≤bits ∧ pair.2.natAbs.size≤bits)
    (envelope : incoming.natAbs+mass pairs<2^bits) :
    (run pairs incoming).work≤pairs.length*stepBudget bits+1 := by
  induction pairs generalizing incoming with
  | nil => simp only [run,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons pair rest ih =>
      rcases pair with ⟨a,b⟩
      have first := operands (a,b) List.mem_cons_self
      have tail := fun pair member => operands pair (List.mem_cons_of_mem (a,b) member)
      have currentBits : incoming.natAbs.size≤bits := Nat.size_le.mpr (by simp only [mass] at envelope; omega)
      have productBits : (a*b).natAbs.size≤bits := Nat.size_le.mpr (by simp only [mass] at envelope; omega)
      have ga := charge_bound a 0 bits first.1 (by simp)
      have gb := charge_bound b 0 bits first.2 (by simp)
      have multiply := charge_bound a b bits first.1 first.2
      have add := charge_bound incoming (a*b) bits currentBits productBits
      rw [run]
      dsimp only
      split
      · have later := ih incoming tail (by simp only [mass] at envelope; omega)
        dsimp only [stepBudget] at later
        change charge a 0+charge b 0+6+(run rest incoming).work≤_
        simp only [List.length_cons,Nat.add_mul,Nat.one_mul,stepBudget]
        omega
      · have triangle := Int.natAbs_add_le incoming (a*b)
        have later := ih (incoming+a*b) tail (by simp only [mass] at envelope; omega)
        dsimp only [stepBudget] at later
        change charge a 0+charge b 0+6+charge a b+charge incoming (a*b)+6+(run rest (incoming+a*b)).work≤_
        simp only [List.length_cons,Nat.add_mul,Nat.one_mul,stepBudget]
        omega

theorem products_bound (pairs : List (Int×Int)) (incoming : Int) :
    (run pairs incoming).products≤pairs.length := by
  induction pairs generalizing incoming with
  | nil => simp [run]
  | cons pair rest ih =>
      rcases pair with ⟨a,b⟩
      rw [run]
      dsimp only
      split <;> simp only [List.length_cons] <;> (first | exact (ih incoming).trans (by omega) | have := ih (incoming+a*b); omega)

theorem prefix_envelope (before after : List (Int×Int)) (incoming : Int) :
    (run before incoming).value.natAbs+mass after ≤ incoming.natAbs+mass (before++after) := by
  have prefixBound := result_bound before incoming
  rw [mass_append]
  omega

theorem prefix_bits (before after : List (Int×Int)) (incoming : Int) (bits : Nat)
    (envelope : incoming.natAbs+mass (before++after)<2^bits) :
    (run before incoming).value.natAbs.size≤bits :=
  Nat.size_le.mpr (lt_of_le_of_lt ((Nat.le_add_right _ _).trans (prefix_envelope before after incoming)) envelope)

theorem permutation_value (left right : List (Int×Int)) (incoming : Int) (same : left.Perm right) :
    (run left incoming).value=(run right incoming).value := by
  rw [value_erasure,value_erasure]
  have summed : total left=total right := by
    simpa only [total] using (same.map (fun pair : Int×Int => pair.1*pair.2)).sum_eq
  exact congrArg (incoming+·) summed

theorem zero_left (b incoming : Int) (rest : List (Int×Int)) :
    (run ((0,b)::rest) incoming).value=(run rest incoming).value := by simp only [run,true_or,↓reduceIte]

theorem zero_right (a incoming : Int) (rest : List (Int×Int)) :
    (run ((a,0)::rest) incoming).value=(run rest incoming).value := by simp only [run,or_true,↓reduceIte]

/-- Unit-series inversion does not skip zero factors in either host. -/
def full : List (Int×Int) → Int → Report
  | [],incoming => ⟨incoming,1,0⟩
  | (a,b)::rest,incoming =>
      let later := full rest (incoming+a*b)
      ⟨later.value,charge a b+charge incoming (a*b)+6+later.work,later.products+1⟩

theorem full_value_erasure (pairs : List (Int×Int)) (incoming : Int) :
    (full pairs incoming).value=incoming+total pairs := by
  induction pairs generalizing incoming with
  | nil => simp [full,total]
  | cons pair rest ih =>
      rcases pair with ⟨a,b⟩
      simpa only [full,total,List.map_cons,List.sum_cons,Int.add_assoc] using ih (incoming+a*b)

theorem full_products (pairs : List (Int×Int)) (incoming : Int) : (full pairs incoming).products=pairs.length := by
  induction pairs generalizing incoming with
  | nil => rfl
  | cons pair rest ih => rcases pair with ⟨a,b⟩; simp only [full,List.length_cons,ih]

theorem full_complete_cost (pairs : List (Int×Int)) (incoming : Int) (bits : Nat)
    (operands : ∀ pair∈pairs, pair.1.natAbs.size≤bits ∧ pair.2.natAbs.size≤bits)
    (envelope : incoming.natAbs+mass pairs<2^bits) :
    (full pairs incoming).work≤pairs.length*stepBudget bits+1 := by
  induction pairs generalizing incoming with
  | nil => simp only [full,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons pair rest ih =>
      rcases pair with ⟨a,b⟩
      have first := operands (a,b) List.mem_cons_self
      have current : incoming.natAbs.size≤bits := Nat.size_le.mpr (by simp only [mass] at envelope; omega)
      have product : (a*b).natAbs.size≤bits := Nat.size_le.mpr (by simp only [mass] at envelope; omega)
      have multiply := charge_bound a b bits first.1 first.2
      have add := charge_bound incoming (a*b) bits current product
      have triangle := Int.natAbs_add_le incoming (a*b)
      have later := ih (incoming+a*b) (fun pair member => operands pair (List.mem_cons_of_mem (a,b) member))
        (by simp only [mass] at envelope; omega)
      simp only [full,List.length_cons,Nat.add_mul,Nat.one_mul,stepBudget] at *
      omega

theorem full_prefix_bits (before after : List (Int×Int)) (incoming : Int) (bits : Nat)
    (envelope : incoming.natAbs+mass (before++after)<2^bits) :
    (full before incoming).value.natAbs.size≤bits := by
  rw [full_value_erasure,← value_erasure before incoming]
  exact prefix_bits before after incoming bits envelope

end Cryptopals.SEASeriesDotWork
