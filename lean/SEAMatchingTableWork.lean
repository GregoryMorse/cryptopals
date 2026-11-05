import SEAPointBucketWork
import SEACrtOrderingWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual paid left rows and their complete collision buckets. Right
images remain individual paid calls for the later budgeted scan. -/
namespace Cryptopals.SEAMatchingTableWork

open AffinePointArithmetic SEAGroupArithmeticWork SEAPointBucketWork

theorem scale_budget_mono (p left right : Nat) (within : left ≤ right) :
    SEAGroupArithmeticWork.scaleBudget p left ≤ SEAGroupArithmeticWork.scaleBudget p right := by
  unfold SEAGroupArithmeticWork.scaleBudget AffineMembershipWork.validatedScalarBudget
    AffineScalarWork.signedBudget AffineScalarWork.naturalBudget
  gcongr

def leftRow (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (q g1 : (curve (a : ZMod p) (b : ZMod p)).Point) (r : Int) : Report (curve (a : ZMod p) (b : ZMod p)).Point :=
  let scaled := SEAGroupArithmeticWork.scale csharp p a b g1 r
  let negative := SEAGroupArithmeticWork.negate csharp p a b scaled.value
  let image := SEAGroupArithmeticWork.add csharp p a b q negative.value
  ⟨image.value, scaled.work + negative.work + image.work + SEAGroupPointKeyWork.encodingCost p image.value + 5⟩

def leftRowBudget (p bits : Nat) : Nat := SEAGroupArithmeticWork.scaleBudget p bits +
  SEAGroupArithmeticWork.negationBudget p + SEAGroupArithmeticWork.additionBudget p + SEAGroupPointKeyWork.encodingBudget p + 5

theorem left_row_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (q g1 : (curve (a : ZMod p) (b : ZMod p)).Point) (r : Int) :
    (leftRow csharp p a b q g1 r).value = q - r • g1 := by
  simp only [leftRow, SEAGroupArithmeticWork.scale, SEAGroupArithmeticWork.negate, SEAGroupArithmeticWork.add, sub_eq_add_neg]

theorem left_row_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (q g1 : (curve (a : ZMod p) (b : ZMod p)).Point) (r : Int) (bits : Nat) (rBits : r.natAbs.size ≤ bits) :
    (leftRow csharp p a b q g1 r).work ≤ leftRowBudget p bits := by
  have scaled := (SEAGroupArithmeticWork.scale_complete_cost csharp p a b aCanonical bCanonical g1 r).trans
    (scale_budget_mono p r.natAbs.size bits rBits)
  have negative := SEAGroupArithmeticWork.negation_complete_cost csharp p a b (SEAGroupArithmeticWork.scale csharp p a b g1 r).value
  have added := SEAGroupArithmeticWork.addition_complete_cost csharp p a b aCanonical bCanonical q
    (SEAGroupArithmeticWork.negate csharp p a b (SEAGroupArithmeticWork.scale csharp p a b g1 r).value).value
  have key := SEAGroupPointKeyWork.encoding_complete_cost p (leftRow csharp p a b q g1 r).value
  dsimp only [leftRow, leftRowBudget] at key ⊢
  omega

def build (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit : Nat)
    (q g1 : (curve (a : ZMod p) (b : ZMod p)).Point) :
    List Int → List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point) →
      Report (List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point))
  | [], table => ⟨table, 1⟩
  | r :: rest, table =>
      let row := leftRow csharp p a b q g1 r
      let inserted := insert p row.value r table
      let later := build csharp p a b limit q g1 rest inserted.value
      ⟨later.value, row.work + inserted.work + SEACrtOrderingWork.administration limit + later.work + 4⟩

def buildBudget (p bits limit count : Nat) : Nat := count *
  (leftRowBudget p bits + insertBudget p limit + SEACrtOrderingWork.administration limit + 4) + 1

theorem build_entries (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit : Nat)
    (q g1 : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int)
    (table : List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) :
    entries (build csharp p a b limit q g1 values table).value = entries table + values.length := by
  induction values generalizing table with
  | nil => simp [build]
  | cons r rest ih =>
      simp only [build, ih, entries_insert, List.length_cons]
      omega

theorem build_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit : Nat)
    (q g1 : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int)
    (table : List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) :
    (build csharp p a b limit q g1 values table).value.length ≤ table.length + values.length := by
  induction values generalizing table with
  | nil => simp [build]
  | cons r rest ih =>
      have inserted := length_insert p (leftRow csharp p a b q g1 r).value r table
      have later := ih (insert p (leftRow csharp p a b q g1 r).value r table).value
      simp only [build, List.length_cons]
      omega

theorem build_lookup (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit : Nat)
    (q g1 query : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int)
    (table : List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) :
    lookup query (build csharp p a b limit q g1 values table).value =
      lookup query table ++ values.filter (fun r => decide (query = q - r • g1)) := by
  induction values generalizing table with
  | nil => simp [build]
  | cons r rest ih =>
      simp only [build, ih, lookup_insert, left_row_value, List.filter_cons]
      by_cases hit : query = q - r • g1
      · simp only [hit, ite_true, decide_true, List.append_assoc, List.singleton_append]
      · simp only [hit, ite_false, decide_false, Bool.false_eq_true]

theorem built_buckets_complete (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit : Nat)
    (q g1 query : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) :
    lookup query (build csharp p a b limit q g1 values []).value = values.filter (fun r => decide (query = q - r • g1)) := by
  simpa only [lookup, List.nil_append] using build_lookup csharp p a b limit q g1 query values []

theorem build_unique (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit : Nat)
    (q g1 : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int)
    (table : List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) (unique : (table.map Bucket.key).Nodup) :
    ((build csharp p a b limit q g1 values table).value.map Bucket.key).Nodup := by
  induction values generalizing table with
  | nil => exact unique
  | cons r rest ih => exact ih _ (keys_nodup p (leftRow csharp p a b q g1 r).value r table unique)

theorem build_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit : Nat)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (q g1 : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int)
    (table : List (Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) (bits : Nat)
    (widths : ∀ r ∈ values, r.natAbs.size ≤ bits)
    (keysFit : table.length + values.length ≤ limit) (entriesFit : entries table + values.length ≤ limit) :
    (build csharp p a b limit q g1 values table).work ≤ buildBudget p bits limit values.length := by
  induction values generalizing table with
  | nil => simp [build, buildBudget]
  | cons r rest ih =>
      have row := left_row_cost csharp p a b aCanonical bCanonical q g1 r bits (widths r List.mem_cons_self)
      have inserted := bounded_insert_cost p (leftRow csharp p a b q g1 r).value r table limit (by simp only [List.length_cons] at keysFit; omega)
        (by simp only [List.length_cons] at entriesFit; omega)
      have nextKeys := length_insert p (leftRow csharp p a b q g1 r).value r table
      have nextEntries := entries_insert p (leftRow csharp p a b q g1 r).value r table
      have later := ih (insert p (leftRow csharp p a b q g1 r).value r table).value
        (fun r member => widths r (List.mem_cons_of_mem _ member))
        (by simp only [List.length_cons] at keysFit; omega) (by simp only [List.length_cons] at entriesFit; omega)
      dsimp only [build]
      simp only [buildBudget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
      omega

def rightRow (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (g2 : (curve (a : ZMod p) (b : ZMod p)).Point) (r : Int) : Report (curve (a : ZMod p) (b : ZMod p)).Point :=
  let scaled := SEAGroupArithmeticWork.scale csharp p a b g2 r
  ⟨scaled.value, scaled.work + SEAGroupPointKeyWork.encodingCost p scaled.value + 3⟩

def rightRowBudget (p bits : Nat) : Nat := SEAGroupArithmeticWork.scaleBudget p bits + SEAGroupPointKeyWork.encodingBudget p + 3

theorem right_row_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (g2 : (curve (a : ZMod p) (b : ZMod p)).Point) (r : Int) : (rightRow csharp p a b g2 r).value = r • g2 := rfl

theorem right_row_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (g2 : (curve (a : ZMod p) (b : ZMod p)).Point) (r : Int) (bits : Nat) (rBits : r.natAbs.size ≤ bits) :
    (rightRow csharp p a b g2 r).work ≤ rightRowBudget p bits := by
  have scaled := (SEAGroupArithmeticWork.scale_complete_cost csharp p a b aCanonical bCanonical g2 r).trans
    (scale_budget_mono p r.natAbs.size bits rBits)
  have key := SEAGroupPointKeyWork.encoding_complete_cost p (rightRow csharp p a b g2 r).value
  dsimp only [rightRow, rightRowBudget] at key ⊢
  omega

end Cryptopals.SEAMatchingTableWork
