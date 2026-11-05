import SEACrtCombinationWork

set_option autoImplicit false
set_option Elab.async false

/-! Source signed lists: inversion is repeated for EACH value, as in the
hosts. The left tie is strict; the right list always retains both copies,
including [0,-1] for modulus one. Failed prefixes retain all earlier fees. -/
namespace Cryptopals.SEACrtSignedWork

open SchoofCrtStepWork SEAFieldScalarWork SEAControllerSignedIndices
open SEAControllerMatchScan SEAControllerCompositeInverse59

def emit (left : Bool) (ell : Nat) (r : Int) : List Int :=
  if left then [centered r ell] else [r, r - ell]

def finishCost (ell : Nat) (r : Int) : Nat :=
  charge 2 r + charge ell (2 * r) + charge r ell + 8

def raw (csharp : Bool) (trace : Int) (ell : Nat) (value inv : Int) : Int :=
  normalize csharp ell ((value - trace) * inv)

def rawCost (csharp : Bool) (trace : Int) (ell : Nat) (value inv : Int) : Nat :=
  charge value trace + charge (value - trace) inv + normalizeCost csharp ell ((value - trace) * inv) + 4

structure Report where
  result : Option (List Int)
  work : Nat

def single (csharp left : Bool) (trace : Int) (base other ell : Nat) (value : Int) : Report :=
  let guard := charge ell 1 + 3
  if ell ≤ 1 then ⟨some (emit left ell 0), guard + finishCost ell 0⟩ else
    let checked := SEAFieldInverseWork.compute csharp ell ((base * other : Nat) : Int)
    let paid := guard + charge base other + checked.work
    match checked.value with
    | none => ⟨none, paid + 1⟩
    | some inv =>
        let r := raw csharp trace ell value inv
        ⟨some (emit left ell r), paid + rawCost csharp trace ell value inv + finishCost ell r + 3⟩

def finishBudget (bits : Nat) : Nat := 3 * (2 * (bits + 3) + 1)^2 + 8
def singleBudget (ell bits : Nat) : Nat :=
  2 * (2 * bits + 1)^2 + SEAFieldInverseWork.budget ell (2 * bits) +
    SEACrtStepWork.arithmeticBudget bits + finishBudget bits + 8

theorem emit_length (left : Bool) (ell : Nat) (r : Int) :
    (emit left ell r).length = if left then 1 else 2 := by
  cases left <;> rfl

theorem raw_cost (csharp : Bool) (trace : Int) (ell : Nat) (value inv : Int)
    (positive : 0 < ell) (bits : Nat) (one : 1 ≤ bits)
    (traceBits : trace.natAbs.size ≤ bits) (ellBits : ell.size ≤ bits)
    (valueBits : value.natAbs.size ≤ bits) (inverseBits : inv.natAbs.size ≤ bits) :
    rawCost csharp trace ell value inv ≤ SEACrtStepWork.arithmeticBudget bits := by
  have paid := SEACrtStepWork.arithmetic_complete_cost csharp trace 1 ell value inv (by omega) positive bits
    traceBits (by simpa using one) ellBits valueBits inverseBits
  unfold rawCost SEACrtStepWork.arithmeticCost at *
  dsimp only at paid
  omega

theorem finish_cost (ell : Nat) (r : Int) (bits : Nat) (ellBits : ell.size ≤ bits)
    (rBits : r.natAbs.size ≤ bits) : finishCost ell r ≤ finishBudget bits := by
  have doubled := signed_product_bits 2 r 2 bits (by decide) rBits
  have twoBits : (2 : Int).natAbs.size = 2 := by decide
  have first := charge_bound 2 r (bits + 3) (by rw [twoBits]; omega) (by omega)
  have second := charge_bound ell (2 * r) (bits + 3)
    (by simp only [Int.natAbs_natCast]; omega) (by omega)
  have third := charge_bound r ell (bits + 3) (by omega) (by simp only [Int.natAbs_natCast]; omega)
  unfold finishCost finishBudget
  omega

theorem single_complete_cost (csharp left : Bool) (trace : Int) (base other ell : Nat) (value : Int)
    (bits : Nat) (one : 1 ≤ bits) (traceBits : trace.natAbs.size ≤ bits)
    (baseBits : base.size ≤ bits) (otherBits : other.size ≤ bits) (ellBits : ell.size ≤ bits)
    (valueBits : value.natAbs.size ≤ bits) :
    (single csharp left trace base other ell value).work ≤ singleBudget ell bits := by
  have guard := charge_bound ell 1 bits (by simpa only [Int.natAbs_natCast] using ellBits) (by simpa using one)
  have productFee := charge_bound base other bits
    (by simpa only [Int.natAbs_natCast] using baseBits) (by simpa only [Int.natAbs_natCast] using otherBits)
  have product := product_bits base other bits bits baseBits otherBits
  have checked := SEAFieldInverseWork.complete_cost csharp ell (2 * bits) ((base * other : Nat) : Int)
    (by simpa only [Int.natAbs_natCast, two_mul] using product)
  unfold single
  dsimp only
  split
  · have finish := finish_cost ell 0 bits ellBits (by simp)
    dsimp only [singleBudget]; omega
  · split
    · dsimp only [singleBudget]; omega
    · rename_i inv returned
      have domain := SEAFieldInverseWork.returned_canonical csharp ell ((base * other : Nat) : Int) inv returned
      have inverseBits := canonical_bits inv ell bits domain.2 ellBits
      have arithmetic := raw_cost csharp trace ell value inv (by omega) bits one traceBits ellBits valueBits inverseBits
      have rCanonical := normalize_canonical csharp ell (by omega : 0 < ell) ((value - trace) * inv)
      have rBits := canonical_bits (raw csharp trace ell value inv) ell bits rCanonical ellBits
      have finish := finish_cost ell (raw csharp trace ell value inv) bits ellBits rBits
      dsimp only [singleBudget]
      omega

def spec (left : Bool) (trace : Int) (base other ell : Nat) (value : Int) : List Int :=
  let r := rightIndex value trace ((base * other : Nat) : Int) (inverse ((base * other : Nat) : Int) ell) ell
  emit left ell r

theorem single_erasure (csharp left : Bool) (trace : Int) (base other ell : Nat) (value : Int)
    (positive : 0 < ell) (coprime : (base * other).Coprime ell) :
    (single csharp left trace base other ell value).result = some (spec left trace base other ell value) := by
  by_cases small : ell ≤ 1
  · have same : ell = 1 := by omega
    subst ell
    simp [single, spec, rightIndex, canonicalIndex]
  · have checked := SEACrtCombinationWork.ready_inverse csharp (base * other) ell coprime (by omega)
    simp only [single, small, ite_false, checked, raw, normalize_exact csharp ell positive, spec, rightIndex, canonicalIndex]

def run (csharp left : Bool) (trace : Int) (base other ell : Nat) : List Int → Report
  | [] => ⟨some [], 1⟩
  | value :: rest =>
      let first := single csharp left trace base other ell value
      match first.result with
      | none => ⟨none, first.work + 1⟩
      | some emitted =>
          let later := run csharp left trace base other ell rest
          ⟨later.result.map (emitted ++ ·), first.work + later.work + 2 * emitted.length + 3⟩

def budget (ell bits count : Nat) : Nat := count * (singleBudget ell bits + 7) + 1

theorem single_length (csharp left : Bool) (trace : Int) (base other ell : Nat) (value : Int)
    (emitted : List Int) (returned : (single csharp left trace base other ell value).result = some emitted) :
    emitted.length = if left then 1 else 2 := by
  unfold single at returned
  dsimp only at returned
  split at returned
  · have same := Option.some.inj returned; rw [← same]; exact emit_length left ell 0
  · split at returned
    · cases returned
    · have same := Option.some.inj returned; rw [← same]; exact emit_length left ell _

theorem run_complete_cost (csharp left : Bool) (trace : Int) (base other ell : Nat) (values : List Int)
    (bits : Nat) (one : 1 ≤ bits) (traceBits : trace.natAbs.size ≤ bits)
    (baseBits : base.size ≤ bits) (otherBits : other.size ≤ bits) (ellBits : ell.size ≤ bits)
    (valueBits : ∀ value ∈ values, value.natAbs.size ≤ bits) :
    (run csharp left trace base other ell values).work ≤ budget ell bits values.length := by
  induction values with
  | nil => simp [run, budget]
  | cons value rest ih =>
      have first := single_complete_cost csharp left trace base other ell value bits one traceBits baseBits otherBits ellBits
        (valueBits value List.mem_cons_self)
      have later := ih (fun value member => valueBits value (List.mem_cons_of_mem _ member))
      unfold run
      dsimp only
      split
      · dsimp only [budget]; simp only [List.length_cons, Nat.add_mul, Nat.one_mul]; omega
      · rename_i emitted returned
        have length := single_length csharp left trace base other ell value emitted returned
        have capacity : emitted.length ≤ 2 := by rw [length]; cases left <;> decide
        dsimp only [budget] at later ⊢
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        omega

theorem run_erasure (csharp left : Bool) (trace : Int) (base other ell : Nat) (values : List Int)
    (positive : 0 < ell) (coprime : (base * other).Coprime ell) :
    (run csharp left trace base other ell values).result = some (values.flatMap (spec left trace base other ell)) := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
      simp only [run, single_erasure csharp left trace base other ell value positive coprime, ih,
        Option.map_some, List.flatMap_cons]

theorem left_list (csharp : Bool) (trace : Int) (base other ell : Nat) (values : List Int)
    (positive : 0 < ell) (coprime : (base * other).Coprime ell) :
    (run csharp true trace base other ell values).result =
      some (leftRepresentatives values trace base other (inverse (base * other) ell) ell) := by
  rw [run_erasure csharp true trace base other ell values positive coprime]
  unfold spec emit leftRepresentatives leftIndex rightIndex
  dsimp only
  simp only [ite_true, Nat.cast_mul, ← List.map_eq_flatMap]

theorem right_list (csharp : Bool) (trace : Int) (base other ell : Nat) (values : List Int)
    (positive : 0 < ell) (coprime : (base * other).Coprime ell) :
    (run csharp false trace base other ell values).result =
      some (rightRepresentatives values trace base other (inverse (base * other) ell) ell) := by
  rw [run_erasure csharp false trace base other ell values positive coprime]
  unfold spec emit rightRepresentatives
  dsimp only
  simp only [Bool.false_eq_true, ite_false, Nat.cast_mul]

end Cryptopals.SEACrtSignedWork
