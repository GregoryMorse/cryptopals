import Solution8_57
import Solution5_36

set_option autoImplicit false

/-! Source-shaped byte comparison and finite incremental subgroup scans.
The collision premise compares each wrong guess with the actual shared
value, rather than requiring injectivity for every pair in the subgroup. -/
namespace Cryptopals.SubgroupSource57

abbrev Byte := Cryptopals.FixedXor.Byte

def differenceFrom : List Byte → List Byte → Byte → Byte
  | left :: rest, right :: tail, difference =>
      differenceFrom rest tail (difference ||| (left ^^^ right))
  | _, _, difference => difference

theorem difference_zero_iff (left right : List Byte) (difference : Byte)
    (sameLength : left.length = right.length) :
    differenceFrom left right difference = 0 ↔ difference = 0 ∧ left = right := by
  induction left generalizing right difference with
  | nil =>
      cases right with
      | nil => simp [differenceFrom]
      | cons head tail => simp at sameLength
  | cons head tail ih =>
      cases right with
      | nil => simp at sameLength
      | cons other rest =>
          have lengths : tail.length = rest.length := by simpa using sameLength
          have bitwise (a b c : Byte) : a ||| (b ^^^ c) = 0 ↔ a = 0 ∧ b = c := by
            bv_decide
          rw [differenceFrom, ih _ _ lengths, bitwise]
          simp only [List.cons.injEq]
          exact and_assoc

def bytesEqual (left right : List Byte) : Bool :=
  decide (left.length = right.length) && (differenceFrom left right 0 == 0)

theorem bytes_equal_iff (left right : List Byte) :
    bytesEqual left right = true ↔ left = right := by
  simp only [bytesEqual, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq]
  constructor
  · intro good
    exact ((difference_zero_iff left right 0 good.1).mp good.2).2
  · intro same
    subst right
    exact ⟨rfl, (difference_zero_iff left left 0 rfl).mpr ⟨rfl, rfl⟩⟩

theorem encode_integer_injective : Function.Injective SRP.encodeInteger := by
  intro left right same
  have decoded := congrArg SRP.decodeInteger same
  simpa only [SRP.decode_encode_integer] using decoded

/-- The actual derived tag, with the handwritten byte/hash specifications.
No collision-resistance assertion follows from this definition. -/
def derivedTag (message : List Byte) (shared : Nat) : List Byte :=
  SHA256.hmac (SHA256.hashBytes (SRP.encodeInteger shared)) message

def scanFrom {G Tag : Type*} [Monoid G] [DecidableEq Tag]
    (base : G) (tag : G → Tag) (expected : Tag) : Nat → Nat → G → Option Nat × Nat
  | 0, _, _ => (none, 0)
  | fuel + 1, index, shared =>
      if tag shared = expected then (some index, 1)
      else
        let result := scanFrom base tag expected fuel (index + 1) (shared * base)
        (result.1, result.2 + 1)

theorem scan_count_bounded {G Tag : Type*} [Monoid G] [DecidableEq Tag]
    (base : G) (tag : G → Tag) (expected : Tag) (fuel index : Nat) (shared : G) :
    (scanFrom base tag expected fuel index shared).2 ≤ fuel := by
  induction fuel generalizing index shared with
  | zero => simp [scanFrom]
  | succ fuel ih =>
      simp only [scanFrom]
      split
      · simp
      · exact Nat.add_le_add_right (ih _ _) 1

theorem scan_result_eq_first {G Tag : Type*} [Monoid G] [DecidableEq Tag]
    (base : G) (tag : G → Tag) (expected : Tag) (fuel index : Nat) :
    (scanFrom base tag expected fuel index (base ^ index)).1 =
      (List.range' index fuel).find? (fun guess => decide (tag (base ^ guess) = expected)) := by
  induction fuel generalizing index with
  | zero => simp [scanFrom]
  | succ fuel ih =>
      by_cases hit : tag (base ^ index) = expected
      · simp [scanFrom, hit, List.range'_succ]
      · simpa [scanFrom, hit, List.range'_succ, pow_succ] using ih (index + 1)

theorem scan_return_cost {G Tag : Type*} [Monoid G] [DecidableEq Tag]
    (base : G) (tag : G → Tag) (expected : Tag) (fuel index : Nat) (shared : G)
    (found : Nat)
    (returned : (scanFrom base tag expected fuel index shared).1 = some found) :
    index ≤ found ∧ (scanFrom base tag expected fuel index shared).2 = found - index + 1 := by
  induction fuel generalizing index shared with
  | zero => simp [scanFrom] at returned
  | succ fuel ih =>
      by_cases matched : tag shared = expected
      · have same : index = found := by simpa [scanFrom, matched] using returned
        subst found
        simp [scanFrom, matched]
      · have tailReturned : (scanFrom base tag expected fuel (index + 1) (shared * base)).1 =
            some found := by simpa [scanFrom, matched] using returned
        obtain ⟨lower, cost⟩ := ih _ _ tailReturned
        simp only [scanFrom, matched, ite_false, cost]
        omega

def scan {G Tag : Type*} [Monoid G] [DecidableEq Tag]
    (base : G) (order : Nat) (tag : G → Tag) (secret : Nat) : Option Nat × Nat :=
  scanFrom base tag (tag (base ^ secret)) order 0 1

theorem scan_eq_model {G Tag : Type*} [CommGroup G] [DecidableEq Tag]
    (base : G) (order : Nat) (tag : G → Tag) (secret : Nat) :
    (scan base order tag secret).1 = SubgroupConfinement.scanTags base order tag secret := by
  simpa only [scan, pow_zero, List.range_eq_range', SubgroupConfinement.scanTags] using
    scan_result_eq_first base tag (tag (base ^ secret)) order 0

theorem scan_recovers_no_false_match {G Tag : Type*} [CommGroup G] [DecidableEq Tag]
    (base : G) (order secret : Nat) (tag : G → Tag)
    (positive : 0 < order) (exactOrder : orderOf base = order)
    (noFalse : ∀ guess < order, guess ≠ secret % order →
      tag (base ^ guess) ≠ tag (base ^ secret)) :
    (scan base order tag secret).1 = some (secret % order) := by
  rw [scan_eq_model]
  unfold SubgroupConfinement.scanTags
  apply List.find?_range_eq_some.mpr
  refine ⟨?_, List.mem_range.mpr (Nat.mod_lt _ positive), ?_⟩
  · have same : base ^ (secret % order) = base ^ secret := by
      rw [← exactOrder, pow_mod_orderOf]
    simp [same]
  · intro guess earlier
    have different : guess ≠ secret % order := by omega
    simpa using noFalse guess (lt_trans earlier (Nat.mod_lt _ positive)) different

theorem scan_completes_with_cost {G Tag : Type*} [CommGroup G] [DecidableEq Tag]
    (base : G) (order secret : Nat) (tag : G → Tag)
    (positive : 0 < order) (exactOrder : orderOf base = order)
    (noFalse : ∀ guess < order, guess ≠ secret % order →
      tag (base ^ guess) ≠ tag (base ^ secret)) :
    scan base order tag secret = (some (secret % order), secret % order + 1) := by
  have recovered := scan_recovers_no_false_match base order secret tag positive exactOrder noFalse
  have cost := scan_return_cost base tag (tag (base ^ secret)) order 0 1
    (secret % order) recovered
  exact Prod.ext recovered (by simpa only [scan, Nat.sub_zero] using cost.2)

theorem distinct_wrong_power {G : Type*} [Group G] (base : G) (order secret guess : Nat)
    (exactOrder : orderOf base = order)
    (within : guess < order) (wrong : guess ≠ secret % order) :
    base ^ guess ≠ base ^ secret := by
  intro same
  have moduli := (pow_eq_pow_iff_modEq).mp same
  change guess % orderOf base = secret % orderOf base at moduli
  rw [exactOrder, Nat.mod_eq_of_lt within] at moduli
  exact wrong moduli

theorem unit_value_product (p : Nat) (left right : (ZMod p)ˣ) :
    ((left * right : (ZMod p)ˣ) : ZMod p).val =
      ((left : ZMod p).val * (right : ZMod p).val) % p := by
  simp only [Units.val_mul, ZMod.val_mul]

theorem unit_value_power (p : Nat) [NeZero p] (base : (ZMod p)ˣ) (exponent : Nat) :
    ((base ^ exponent : (ZMod p)ˣ) : ZMod p).val =
      ModularArithmetic.powMod (base : ZMod p).val exponent p := by
  rw [ModularArithmetic.powMod_eq]
  simp only [Units.val_pow_eq_pow_val]
  have equality : (((base : ZMod p).val ^ exponent : Nat) : ZMod p) =
      (base : ZMod p) ^ exponent := by
    rw [Nat.cast_pow, ZMod.natCast_zmod_val]
  have values := congrArg ZMod.val equality
  rw [ZMod.val_natCast] at values
  exact values.symm

end Cryptopals.SubgroupSource57
