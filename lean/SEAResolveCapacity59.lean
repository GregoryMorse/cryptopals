import SEAResolveCounterWork

set_option autoImplicit false
set_option Elab.async false

/-! A positive matching counter forces the *entire* current CRT search
    space below the square of the matching budget. This uses the admission
    check before either list is built, including when a later scan aborts. -/
namespace Cryptopals.SEAResolveCapacity59

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback
open SEAControllerExactCompletion SEAControllerSingletonState59
open SEAControllerCombinationLengths SEAControllerPrimePartition59

def volume (xs : List Observation) : Nat := (xs.map fun o => o.candidates.length).prod

theorem volume_positive (xs : List Observation)
    (nonempty : ∀ o ∈ xs, 1 ≤ o.candidates.length) : 0 < volume xs := by
  induction xs with
  | nil => exact Nat.zero_lt_one
  | cons x xs ih =>
      exact Nat.mul_pos (nonempty x List.mem_cons_self)
        (ih fun y hy => nonempty y (List.mem_cons_of_mem _ hy))

private theorem fold_volume (xs : List Observation) (start : Nat) :
    xs.foldl (fun n o => n * o.candidates.length) start = start * volume xs := by
  induction xs generalizing start with
  | nil => simp [volume]
  | cons x xs ih =>
      rw [List.foldl_cons, ih, Nat.mul_assoc]
      rfl

theorem restrictions_volume (xs : List Observation) :
    volume (restrictions xs) = volume xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      simp [volume, restrictions] at ih
      by_cases one : x.candidates.length = 1 <;> simp [volume, restrictions, one, ih]

theorem groups_volume (xs : List Observation) :
    let g := SEACrtPreparationProgram.groups xs
    g.leftCount * g.rightCount = volume xs := by
  obtain ⟨⟨left, right⟩, perm⟩ := SEACrtPreparationProgram.groups_valid xs
  dsimp only
  rw [left, right, candidateCount, candidateCount, fold_volume, fold_volume,
    Nat.one_mul, Nat.one_mul]
  simpa only [volume, List.map_append, List.prod_append] using
    (perm.map (fun o => o.candidates.length)).prod_eq

theorem admitted_size (xs : List Observation) (limit : Nat) (fits : limit ≤ 2147483647)
    (passes : (SEACrtPreparationProgram.groups xs).leftCount +
      2 * (SEACrtPreparationProgram.groups xs).rightCount ≤ limit) :
    (volume xs).size ≤ 62 := by
  have left : (SEACrtPreparationProgram.groups xs).leftCount ≤ 2147483647 := by omega
  have right : (SEACrtPreparationProgram.groups xs).rightCount ≤ 2147483647 := by omega
  apply Nat.size_le.mpr
  rw [← groups_volume xs]
  exact lt_of_le_of_lt (Nat.mul_le_mul left right) (by decide)

variable {p : Nat} [Fact (Nat.Prime p)]

theorem rejected_zero (csharp : Bool) (a b : Int)
    (first : (curve (a : ZMod p) (b : ZMod p)).Point)
    (rest : List (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int)
    (base bound : Nat) (xs : List Observation) (limit : Nat)
    (ready : PrimeReady xs base)
    (reject : limit < (SEACrtPreparationProgram.groups xs).leftCount +
      2 * (SEACrtPreparationProgram.groups xs).rightCount) :
    (SEAResolvedMatchingWork.compute csharp p a b first rest trace base bound xs limit).counter = 0 := by
  simp only [SEAResolvedMatchingWork.compute, SEAMatchGeneratedScanWork.compute,
    SEAMatchingPreparationWork.compute,
    SEACrtPreparationProgram.prepared_result csharp trace base xs limit ready, reject, ite_true]

/-- Every positive charge is after the full-modulus gate and inside the
    62-bit product range, even if the two-list search later declines. -/
theorem positive_guards (csharp verified finalCall : Bool) (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point)
    (xs : List Observation) (bound limit : Nat)
    (ready : PrimeReady xs 1) (fits : limit ≤ 2147483647)
    (positive : 0 < (SEAResolveProgramWork.compute csharp verified finalCall p a b
      points xs bound limit).counter) :
    2 * bound < product xs ∧ (volume xs).size ≤ 62 := by
  unfold SEAResolveProgramWork.compute at positive
  split at positive
  · exact False.elim (Nat.lt_irrefl 0 positive)
  dsimp only at positive
  rw [SEACrtSingletonWork.source_result csharp xs ready] at positive
  dsimp only at positive
  rw [SEAResolveCrtDomain.computed_full_product xs] at positive
  split at positive
  · exact False.elim (Nat.lt_irrefl 0 positive)
  split at positive
  · exact False.elim (Nat.lt_irrefl 0 positive)
  rename_i proceed
  refine ⟨Nat.lt_of_not_ge (fun h => proceed (Or.inl h)), ?_⟩
  rw [← restrictions_volume xs]
  apply admitted_size _ limit fits
  by_contra! rejected
  cases points with
  | nil => exact False.elim (Nat.lt_irrefl 0 positive)
  | cons first rest =>
      dsimp only at positive
      rw [rejected_zero csharp a b first rest _ _ bound _ limit
        (SEAResolveCrtDomain.remaining_ready xs ready) rejected] at positive
      exact Nat.lt_irrefl 0 positive

end Cryptopals.SEAResolveCapacity59
