import SEASeriesDotWork

set_option autoImplicit false

/-! Complete signed triple-product accumulation, including zero terms.
Every term pays both unreduced multiplications before its addition. The
original factor heights and capacity bound every prefix, including the
first product when the third factor is zero. -/
namespace Cryptopals.SEAUnreducedTripleWork

open SchoofCrtStepWork

structure Term where
  x : Int
  y : Int
  z : Int

def product (term : Term) : Int := (term.x*term.y)*term.z

def mass : List Term → Nat
  | [] => 0
  | first::rest => (product first).natAbs+mass rest

def total (terms : List Term) : Int := (terms.map product).sum

structure Report where
  value : Int
  work : Nat
  multiplications : Nat

def run : List Term → Int → Report
  | [],incoming => ⟨incoming,1,0⟩
  | first::rest,incoming =>
      let pair := first.x*first.y
      let triple := pair*first.z
      let later := run rest (incoming+triple)
      ⟨later.value,charge first.x first.y+charge pair first.z+
        charge incoming triple+9+later.work,later.multiplications+2⟩

def FactorsWithin (bits : Nat) (terms : List Term) : Prop :=
  ∀ term∈terms, term.x.natAbs.size≤bits ∧ term.y.natAbs.size≤bits ∧ term.z.natAbs.size≤bits

def stepBudget (bits : Nat) : Nat := 3*(2*bits+1)^2+9

theorem mass_append (left right : List Term) : mass (left++right)=mass left+mass right := by
  induction left with
  | nil => simp only [List.nil_append,mass,Nat.zero_add]
  | cons first rest ih => simp only [List.cons_append,mass,ih,Nat.add_assoc]

theorem total_append (left right : List Term) : total (left++right)=total left+total right := by
  simp only [total,List.map_append,List.sum_append]

theorem value_erasure (terms : List Term) (incoming : Int) :
    (run terms incoming).value=incoming+total terms := by
  induction terms generalizing incoming with
  | nil => simp [run,total]
  | cons first rest ih =>
      simpa only [run,total,List.map_cons,List.sum_cons,product,Int.add_assoc] using ih (incoming+product first)

theorem multiplications_exact (terms : List Term) (incoming : Int) :
    (run terms incoming).multiplications=2*terms.length := by
  induction terms generalizing incoming with
  | nil => simp only [run,List.length_nil,Nat.mul_zero]
  | cons first rest ih => simp only [run,List.length_cons,ih,Nat.mul_add,Nat.mul_one]

theorem product_bits (term : Term) (bits : Nat)
    (hx : term.x.natAbs.size≤bits) (hy : term.y.natAbs.size≤bits) (hz : term.z.natAbs.size≤bits) :
    (product term).natAbs.size≤3*bits := by
  have pair := signed_product_bits term.x term.y bits bits hx hy
  have triple := signed_product_bits (term.x*term.y) term.z (bits+bits) bits pair hz
  simpa only [product,show bits+bits+bits=3*bits by omega] using triple

theorem uniform_mass (terms : List Term) (bits : Nat) (bounded : FactorsWithin bits terms) :
    mass terms≤terms.length*2^(3*bits) := by
  induction terms with
  | nil => simp [mass]
  | cons first rest ih =>
      have firstBound := bounded first List.mem_cons_self
      have magnitude := Nat.size_le.mp (product_bits first bits firstBound.1 firstBound.2.1 firstBound.2.2)
      have later := ih (fun term member => bounded term (List.mem_cons_of_mem first member))
      simp only [mass,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem uniform_envelope (terms : List Term) (bits capacity : Nat) (fits : terms.length≤capacity)
    (bounded : FactorsWithin bits terms) : mass terms<2^(3*bits+capacity.size) := by
  have bound := uniform_mass terms bits bounded
  have cap : capacity<2^capacity.size := Nat.size_le.mp (Nat.le_refl _)
  rw [pow_add]
  exact bound.trans_lt (lt_of_le_of_lt (Nat.mul_le_mul_right _ fits)
    (by simpa only [Nat.mul_comm] using Nat.mul_lt_mul_of_pos_left cap (Nat.two_pow_pos (3*bits))))

theorem total_bound (terms : List Term) : (total terms).natAbs≤mass terms := by
  induction terms with
  | nil => simp [total,mass]
  | cons first rest ih =>
      have triangle := Int.natAbs_add_le (product first) (total rest)
      change (product first+total rest).natAbs≤(product first).natAbs+mass rest
      omega

theorem result_bound (terms : List Term) (incoming : Int) :
    (run terms incoming).value.natAbs ≤ incoming.natAbs+mass terms := by
  rw [value_erasure]
  exact (Int.natAbs_add_le _ _).trans (Nat.add_le_add_left (total_bound terms) _)

theorem prefix_envelope (before after : List Term) (incoming : Int) :
    (run before incoming).value.natAbs+mass after ≤ incoming.natAbs+mass (before++after) := by
  have bound := result_bound before incoming
  rw [mass_append]
  omega

theorem prefix_bits (before after : List Term) (incoming : Int) (bits : Nat)
    (envelope : incoming.natAbs+mass (before++after)<2^bits) :
    (run before incoming).value.natAbs.size≤bits :=
  Nat.size_le.mpr (lt_of_le_of_lt ((Nat.le_add_right _ _).trans (prefix_envelope before after incoming)) envelope)

theorem complete_cost (terms : List Term) (incoming : Int) (factorBits bits : Nat)
    (bounded : FactorsWithin factorBits terms) (room : 3*factorBits≤bits)
    (envelope : incoming.natAbs+mass terms<2^bits) :
    (run terms incoming).work≤terms.length*stepBudget bits+1 := by
  induction terms generalizing incoming with
  | nil => simp only [run,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons first rest ih =>
      have firstBound := bounded first List.mem_cons_self
      have hx : first.x.natAbs.size≤bits := firstBound.1.trans (by omega)
      have hy : first.y.natAbs.size≤bits := firstBound.2.1.trans (by omega)
      have hz : first.z.natAbs.size≤bits := firstBound.2.2.trans (by omega)
      have pair := (signed_product_bits first.x first.y factorBits factorBits firstBound.1 firstBound.2.1).trans
        (by omega : factorBits+factorBits≤bits)
      have triple := (product_bits first factorBits firstBound.1 firstBound.2.1 firstBound.2.2).trans room
      have current : incoming.natAbs.size≤bits := Nat.size_le.mpr (by simp only [mass] at envelope; omega)
      have multiply1 := charge_bound first.x first.y bits hx hy
      have multiply2 := charge_bound (first.x*first.y) first.z bits pair hz
      have add := charge_bound incoming (product first) bits current triple
      have triangle := Int.natAbs_add_le incoming (product first)
      have later := ih (incoming+product first)
        (fun term member => bounded term (List.mem_cons_of_mem first member))
        (by simp only [mass] at envelope; omega)
      simp only [run,List.length_cons,Nat.add_mul,Nat.one_mul,stepBudget,product] at *
      omega

theorem original_input_cost (terms : List Term) (factorBits capacity : Nat)
    (fits : terms.length≤capacity) (bounded : FactorsWithin factorBits terms) :
    (run terms 0).work≤capacity*stepBudget (3*factorBits+capacity.size)+1 := by
  have envelope := uniform_envelope terms factorBits capacity fits bounded
  have cost := complete_cost terms 0 factorBits (3*factorBits+capacity.size) bounded (by omega)
    (by simpa only [Int.natAbs_zero,Nat.zero_add] using envelope)
  exact cost.trans (Nat.add_le_add_right (Nat.mul_le_mul_right _ fits) _)

theorem original_input_result_bits (terms : List Term) (factorBits capacity : Nat)
    (fits : terms.length≤capacity) (bounded : FactorsWithin factorBits terms) :
    (run terms 0).value.natAbs.size≤3*factorBits+capacity.size := by
  have bound := result_bound terms 0
  have envelope := uniform_envelope terms factorBits capacity fits bounded
  exact Nat.size_le.mpr (lt_of_le_of_lt (by simpa only [Int.natAbs_zero,Nat.zero_add] using bound) envelope)

theorem permutation_value (left right : List Term) (incoming : Int) (same : left.Perm right) :
    (run left incoming).value=(run right incoming).value := by
  rw [value_erasure,value_erasure]
  have summed : total left=total right := by simpa only [total] using (same.map product).sum_eq
  exact congrArg (incoming+·) summed

end Cryptopals.SEAUnreducedTripleWork
