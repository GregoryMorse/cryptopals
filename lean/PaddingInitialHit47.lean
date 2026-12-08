import PaddingPairWideBoundary47

set_option autoImplicit false

namespace Cryptopals.PaddingInitialHit47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceScan PaddingSourceController PaddingLinearSelectorFamily47
open PaddingLinearPlateauFamily47

theorem initial_quotient (b : Int) (positiveB : 0 < b) :
    ceilDiv (256 * b) (3 * b) = 86 := by
  have upper := (ceiling_division (256 * b) (3 * b) 86 (by omega)).mpr
    (by omega)
  have lower : ¬ ceilDiv (256 * b) (3 * b) ≤ 85 := by
    intro bound
    have impossible :=
      (ceiling_division (256 * b) (3 * b) 85 (by omega)).mp bound
    omega
  omega

theorem initial_scan_hit (b : Int) (fuel : Nat)
    (largeB : 387 < b) (enough : 44 ≤ fuel) :
    (scan (honestOracle b) 86 (86 + (fuel : Int) - 1) fuel).answer =
      some 129 ∧
    (scan (honestOracle b) 86 (86 + (fuel : Int) - 1) fuel).calls = 44 := by
  let last := 86 + (fuel : Int) - 1
  have accepted : honestOracle b 129 = true := by
    simpa [honestOracle, PrefixAccepted, Bool.and_eq_true] using
      (separated_candidates_share_hits b 1 (by omega) (by omega)
        (by omega)).1
  have rejected : ∀ multiplier, 86 ≤ multiplier → multiplier < 129 →
      honestOracle b multiplier = false := by
    intro multiplier low high
    exact rejects_between b 0 multiplier (by omega) (by omega)
      (by omega) (by omega) (by omega)
  cases answer : (scan (honestOracle b) 86 last fuel).answer with
  | none =>
      have detail := absent_properties (honestOracle b) 86 last fuel answer
      have count : (scan (honestOracle b) 86 last fuel).calls = fuel := by
        have length : (last - 86 + 1).toNat = fuel := by
          dsimp [last]
          omega
        rw [detail.1, length]
        simp
      have denied := detail.2 129 (by omega)
        (by rw [count]; omega)
      rw [accepted] at denied
      contradiction
  | some value =>
      have detail := found_properties (honestOracle b) 86 last value fuel answer
      have same : value = 129 := by
        by_contra different
        by_cases earlier : value < 129
        · have falseAt := rejected value detail.1 earlier
          rw [falseAt] at detail
          simp at detail
        · have denied := detail.2.2.2.2 129 (by omega) (by omega)
          rw [accepted] at denied
          contradiction
      subst value
      constructor
      · rfl
      · have count := detail.2.2.2.1
        norm_num at count
        exact count

theorem initial_choose_hit (b : Int) (initial : State) (fuel : Nat)
    (largeB : 387 < b) (enough : 44 ≤ fuel)
    (noPrevious : initial.previous = none) :
    (choose (honestOracle b) (256 * b) b initial fuel).answer = some 129 ∧
    (choose (honestOracle b) (256 * b) b initial fuel).calls = 44 := by
  have quotient := initial_quotient b (by omega)
  simpa only [choose, noPrevious, quotient, linear] using
    initial_scan_hit b fuel largeB enough

theorem first_hit_residue (b message : Int) (_positiveB : 0 < b)
    (inBand : 2 * b ≤ message ∧ message < 3 * b) :
    (message * 129) % (256 * b) =
      2 * b + 129 * (message - 2 * b) := by
  have residueRange : 0 ≤ 2 * b + 129 * (message - 2 * b) ∧
      2 * b + 129 * (message - 2 * b) < 256 * b := by
    omega
  have product : message * 129 =
      (2 * b + 129 * (message - 2 * b)) + 256 * b := by
    ring
  rw [product, Int.add_emod]
  simp only [Int.emod_self, add_zero, Int.emod_emod]
  exact Int.emod_eq_of_lt residueRange.1 residueRange.2

/-- The first successful executable query leaves exactly a contiguous
    prefix of the original candidate interval, expressed as a set. -/
theorem first_refine_candidates (b message : Int)
    (positiveB : 0 < b)
    (inBand : 2 * b ≤ message ∧ message < 3 * b) :
    ContainsAny (PaddingOracleHostMerge.refine
      [(2 * b, 3 * b - 1)] 129 (256 * b) b) message ↔
    message ≤ 2 * b + (b - 1) / 129 := by
  have represented : Represents
      (PaddingOracleHostMerge.refine [(2 * b, 3 * b - 1)]
        129 (256 * b) b) [129] (256 * b) b :=
    PaddingOracleHostMerge.refine_represents _ [] 129 (256 * b) b
      (by omega) (by omega) positiveB (by omega)
      (initial_represents (256 * b) b)
  have initialAccepted : PrefixAccepted message (256 * b) b := by
    unfold PrefixAccepted
    rw [Int.emod_eq_of_lt (by omega) (by omega)]
    exact inBand
  have acceptedIff : PrefixAccepted (message * 129) (256 * b) b ↔
      message ≤ 2 * b + (b - 1) / 129 := by
    unfold PrefixAccepted
    rw [first_hit_residue b message positiveB inBand]
    have divided : message - 2 * b ≤ (b - 1) / 129 ↔
        (message - 2 * b) * 129 ≤ b - 1 :=
      Int.le_ediv_iff_mul_le (by decide : 0 < (129 : Int))
    constructor
    · rintro ⟨_, upper⟩
      have integerBound : (message - 2 * b) * 129 ≤ b - 1 := by omega
      have quotientBound := divided.mpr integerBound
      omega
    · intro bound
      have quotientBound : message - 2 * b ≤ (b - 1) / 129 := by omega
      have integerBound := divided.mp quotientBound
      constructor <;> omega
  have semantic := represented message (by omega)
  have matchesIff : Matches [129] message (256 * b) b ↔
      PrefixAccepted (message * 129) (256 * b) b := by
    simp [Matches]
  rw [matchesIff, acceptedIff] at semantic
  simpa only [initialAccepted, true_and] using semantic

theorem first_refine_exact_list (b : Int) (largeB : 387 < b) :
    PaddingOracleHostMerge.refine [(2 * b, 3 * b - 1)] 129 (256 * b) b =
      [(2 * b, 2 * b + (b - 1) / 129)] := by
  have firstQ : max 0
      (ceilDiv ((2 * b) * 129 - (3 * b - 1)) (256 * b)) = 1 := by
    have upper := (ceiling_division _ _ 1 (by omega : 0 < 256 * b)).mpr
      (by omega : (2 * b) * 129 - (3 * b - 1) ≤ 1 * (256 * b))
    have lower : ¬ ceilDiv ((2 * b) * 129 - (3 * b - 1)) (256 * b) ≤ 0 := by
      intro bound
      have impossible := (ceiling_division _ _ 0
        (by omega : 0 < 256 * b)).mp bound
      omega
    omega
  have lastQ : ((3 * b - 1) * 129 - 2 * b) / (256 * b) = 1 := by
    rw [Int.ediv_eq_iff_of_pos (by omega : 0 < 256 * b)]
    constructor <;> omega
  let upper := 2 * b + (b - 1) / 129
  have upperQuotient : (3 * b - 1 + 256 * b) / 129 = upper := by
    dsimp [upper]
    omega
  have upperInside : upper ≤ 3 * b - 1 := by
    dsimp [upper]
    omega
  have point : refineRange (2 * b, 3 * b - 1) 129 1 (256 * b) b =
      (2 * b, upper) := by
    apply Prod.ext
    · dsimp [refineRange]
      have ceiling : ceilDiv (2 * b + 1 * (256 * b)) 129 = 2 * b := by
        have le := (ceiling_division _ _ (2 * b) (by decide : 0 < (129 : Int))).mpr
          (by omega : 2 * b + 1 * (256 * b) ≤ (2 * b) * 129)
        have notLe : ¬ ceilDiv (2 * b + 1 * (256 * b)) 129 ≤ 2 * b - 1 := by
          intro bound
          have impossible := (ceiling_division _ _ (2 * b - 1)
            (by decide : 0 < (129 : Int))).mp bound
          omega
        omega
      rw [ceiling]
      simp
    · dsimp [refineRange]
      simp only [one_mul]
      rw [upperQuotient]
      simp [upperInside]
  have one : PaddingOracleHostRefine.refineOne
      (2 * b, 3 * b - 1) 129 (256 * b) b = [(2 * b, upper)] := by
    have intervalPositive : 2 * b ≤ upper := by
      dsimp [upper]
      omega
    have retained : PaddingOracleHostRefine.retainProposal
        (2 * b, 3 * b - 1) 129 1 (256 * b) b =
        some (2 * b, upper) := by
      simp [PaddingOracleHostRefine.retainProposal, point, intervalPositive]
    have range : PaddingOracleHostRefine.intRange 1 1 = [1] := by
      norm_num [PaddingOracleHostRefine.intRange]
    simp only [PaddingOracleHostRefine.refineOne, firstQ, lastQ,
      range, List.filterMap_cons, List.filterMap_nil, retained]
  simp [PaddingOracleHostMerge.refine,
    PaddingOracleHostRefine.rawRefine, one,
    PaddingOracleHostMerge.sortIntervals,
    PaddingOracleHostMerge.insertInterval,
    PaddingOracleHostMerge.mergeSorted,
    PaddingOracleHostMerge.mergeStep, upper]

end Cryptopals.PaddingInitialHit47
