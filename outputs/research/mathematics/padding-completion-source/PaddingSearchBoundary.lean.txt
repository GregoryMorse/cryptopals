import PaddingSingleCompletion

set_option autoImplicit false

namespace Cryptopals.PaddingSearchBoundary
open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace

theorem adjacent_residue (value multiplier modulus : Int) :
    ((value + 1) * multiplier) % modulus =
      ((value * multiplier) % modulus + multiplier) % modulus := by
  simp only [Int.add_mul, Int.one_mul, Int.add_emod, Int.emod_emod]

theorem accepted_adjacent_no_wrap (value multiplier modulus b : Int)
    (_positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (positiveMultiplier : 0 < multiplier) (belowWrap : multiplier < modulus - b)
    (before : PrefixAccepted (value * multiplier) modulus b)
    (after : PrefixAccepted ((value + 1) * multiplier) modulus b) :
    ((value + 1) * multiplier) % modulus = (value * multiplier) % modulus + multiplier := by
  have relation := adjacent_residue value multiplier modulus
  unfold PrefixAccepted at before after
  by_cases under : (value * multiplier) % modulus + multiplier < modulus
  · rw [relation, Int.emod_eq_of_lt (by omega) under]
  · have canonical : 0 ≤ (value * multiplier) % modulus + multiplier - modulus ∧
        (value * multiplier) % modulus + multiplier - modulus < modulus := by omega
    have wrapped : ((value * multiplier) % modulus + multiplier) % modulus =
        (value * multiplier) % modulus + multiplier - modulus := by
      calc
        _ = ((value * multiplier) % modulus + multiplier - modulus) % modulus := by
          simp only [Int.sub_emod, Int.emod_self, Int.sub_zero, Int.emod_emod]
        _ = _ := Int.emod_eq_of_lt canonical.1 canonical.2
    rw [relation, wrapped] at after
    omega

theorem consecutive_residue_span (lower multiplier modulus b : Int) (distance : Nat)
    (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (positiveMultiplier : 0 < multiplier) (belowWrap : multiplier < modulus - b)
    (every : ∀ offset : Nat, offset ≤ distance →
      PrefixAccepted ((lower + (offset : Int)) * multiplier) modulus b) :
    ((lower + (distance : Int)) * multiplier) % modulus =
      (lower * multiplier) % modulus + (distance : Int) * multiplier := by
  induction distance with
  | zero => simp
  | succ distance ih =>
    have previous := ih (fun offset bound => every offset (by omega))
    have last : PrefixAccepted (((lower + (distance : Int)) + 1) * multiplier) modulus b := by
      simpa only [Int.natCast_add, Int.natCast_one, Int.add_assoc] using
        every (distance + 1) (Nat.le_refl _)
    have step := accepted_adjacent_no_wrap (lower + (distance : Int)) multiplier modulus b
      positiveB width positiveMultiplier belowWrap (every distance (by omega)) last
    have result := step.trans (congrArg (fun value => value + multiplier) previous)
    simpa only [Int.natCast_add, Int.natCast_one, Int.add_assoc, Int.add_mul, Int.one_mul] using result

theorem consecutive_diameter_bound (lower multiplier modulus b : Int) (distance : Nat)
    (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (positiveMultiplier : 0 < multiplier) (belowWrap : multiplier < modulus - b)
    (every : ∀ offset : Nat, offset ≤ distance →
      PrefixAccepted ((lower + (offset : Int)) * multiplier) modulus b) :
    (distance : Int) * multiplier ≤ b - 1 := by
  have first := every 0 (by omega)
  have last := every distance (Nat.le_refl _)
  have span := consecutive_residue_span lower multiplier modulus b distance
    positiveB width positiveMultiplier belowWrap every
  simp only [Int.natCast_zero, Int.add_zero] at first
  unfold PrefixAccepted at first last
  omega

theorem refined_single_diameter (old : List Interval) (lower upper multiplier modulus b : Int)
    (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (positiveMultiplier : 0 < multiplier) (belowWrap : multiplier < modulus - b)
    (domain : PaddingSourceController.IntervalDomain b old)
    (single : PaddingOracleHostMerge.refine old multiplier modulus b = [(lower, upper)]) :
    lower ≤ upper ∧ (upper - lower) * multiplier ≤ b - 1 := by
  have resultDomain := PaddingSourceController.refine_domain b modulus multiplier old domain
  have limits := resultDomain (lower, upper) (by rw [single]; simp)
  have every : ∀ offset : Nat, offset ≤ (upper - lower).toNat →
      PrefixAccepted ((lower + (offset : Int)) * multiplier) modulus b := by
    intro offset bound
    have inside : ContainsAny (PaddingOracleHostMerge.refine old multiplier modulus b)
        (lower + (offset : Int)) :=
      ⟨(lower, upper), by rw [single]; simp, ⟨by omega, by omega⟩⟩
    have candidate := (PaddingOracleHostMerge.refine_exact old multiplier modulus b _).mp inside
    exact ((candidate_after_iff old multiplier modulus b _ positiveMultiplier (by omega)
      (by omega) positiveB width).mp candidate).2
  have bounded := consecutive_diameter_bound lower multiplier modulus b (upper - lower).toNat
    positiveB width positiveMultiplier belowWrap every
  have cast : ((upper - lower).toNat : Int) = upper - lower := by omega
  rw [cast] at bounded
  exact ⟨limits.2.1, bounded⟩

theorem refined_singleton_if_large (old : List Interval) (lower upper multiplier modulus b : Int)
    (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (large : b ≤ multiplier) (belowWrap : multiplier < modulus - b)
    (domain : PaddingSourceController.IntervalDomain b old)
    (single : PaddingOracleHostMerge.refine old multiplier modulus b = [(lower, upper)]) :
    lower = upper := by
  have bounded := refined_single_diameter old lower upper multiplier modulus b
    positiveB width (by omega) belowWrap domain single
  by_cases equal : lower = upper
  · exact equal
  · have scaled := Int.mul_le_mul_of_nonneg_right
      (show 1 ≤ upper - lower by omega) (show 0 ≤ multiplier by omega)
    simp only [Int.one_mul] at scaled
    omega

def edgeMessage (b : Int) : Int := 3 * b - 2
def edgeModulus (b stride : Int) : Int := edgeMessage b * stride - 1

theorem edge_modulus_positive (b stride : Int) (largeB : 3 ≤ b) (largeStride : 3 ≤ stride) :
    3 * b ≤ edgeModulus b stride := by
  have product := Int.mul_le_mul_of_nonneg_left largeStride (show 0 ≤ edgeMessage b by
    unfold edgeMessage; omega)
  unfold edgeModulus edgeMessage at product ⊢
  omega

theorem edge_message_conforming (b stride : Int) (largeB : 3 ≤ b) (largeStride : 3 ≤ stride) :
    0 ≤ edgeMessage b ∧ edgeMessage b < edgeModulus b stride ∧
      PrefixAccepted (edgeMessage b) (edgeModulus b stride) b := by
  have width := edge_modulus_positive b stride largeB largeStride
  have canonical : 0 ≤ edgeMessage b ∧ edgeMessage b < edgeModulus b stride := by
    unfold edgeMessage; omega
  refine ⟨canonical.1, canonical.2, ?_⟩
  unfold PrefixAccepted
  rw [Int.emod_eq_of_lt canonical.1 canonical.2]
  unfold edgeMessage
  omega

theorem edge_unit_witness (b stride : Int) (largeB : 3 ≤ b) (largeStride : 3 ≤ stride) :
    (edgeMessage b * stride) % edgeModulus b stride = 1 := by
  have width := edge_modulus_positive b stride largeB largeStride
  have value : edgeMessage b * stride = 1 + edgeModulus b stride := by unfold edgeModulus; omega
  rw [value, Int.add_emod, Int.emod_self, Int.add_zero, Int.emod_emod,
    Int.emod_eq_of_lt (by omega : 0 ≤ (1 : Int)) (by omega)]

theorem edge_gap_residue (b stride quotient remainder : Int)
    (largeB : 3 ≤ b) (_largeStride : 3 ≤ stride)
    (quotientRange : 2 ≤ quotient ∧ quotient < 2 * b)
    (remainderRange : 0 ≤ remainder ∧ remainder < stride) :
    (edgeMessage b * (stride * quotient + remainder)) % edgeModulus b stride =
      quotient + edgeMessage b * remainder := by
  have positiveMessage : 0 < edgeMessage b := by unfold edgeMessage; omega
  have product := Int.mul_le_mul_of_nonneg_left
    (show remainder ≤ stride - 1 by omega) (show 0 ≤ edgeMessage b by omega)
  rw [Int.mul_sub, Int.mul_one] at product
  have nonnegative := Int.mul_nonneg (show 0 ≤ edgeMessage b by omega) remainderRange.1
  have residueRange : 0 ≤ quotient + edgeMessage b * remainder ∧
      quotient + edgeMessage b * remainder < edgeModulus b stride := by
    dsimp only [edgeModulus, edgeMessage] at product nonnegative ⊢
    omega
  have identity : edgeMessage b * stride = edgeModulus b stride + 1 := by unfold edgeModulus; omega
  have decomposition : edgeMessage b * (stride * quotient + remainder) =
      (quotient + edgeMessage b * remainder) + quotient * edgeModulus b stride := by
    rw [Int.mul_add, ← Int.mul_assoc, identity, Int.add_mul, Int.one_mul,
      Int.mul_comm (edgeModulus b stride) quotient]
    omega
  rw [decomposition, Int.add_mul_emod_self_right,
    Int.emod_eq_of_lt residueRange.1 residueRange.2]

theorem edge_gap_rejects (b stride quotient remainder : Int)
    (largeB : 3 ≤ b) (largeStride : 3 ≤ stride)
    (quotientRange : 2 ≤ quotient ∧ quotient < 2 * b)
    (remainderRange : 0 ≤ remainder ∧ remainder < stride) :
    ¬PrefixAccepted (edgeMessage b * (stride * quotient + remainder)) (edgeModulus b stride) b := by
  intro accepted
  unfold PrefixAccepted at accepted
  rw [edge_gap_residue b stride quotient remainder largeB largeStride quotientRange remainderRange] at accepted
  by_cases zero : remainder = 0
  · subst remainder
    simp only [Int.mul_zero, Int.add_zero] at accepted
    omega
  · have product := Int.mul_le_mul_of_nonneg_left
      (show 1 ≤ remainder by omega) (show 0 ≤ edgeMessage b by unfold edgeMessage; omega)
    simp only [Int.mul_one] at product
    unfold edgeMessage at product accepted
    omega

theorem edge_long_rejection_gap (b stride multiplier : Int)
    (largeB : 3 ≤ b) (largeStride : 3 ≤ stride)
    (range : 2 * stride ≤ multiplier ∧ multiplier < (2 * b) * stride) :
    ¬PrefixAccepted (edgeMessage b * multiplier) (edgeModulus b stride) b := by
  have positiveStride : 0 < stride := by omega
  have lower : 2 ≤ multiplier / stride :=
    (Int.le_ediv_iff_mul_le positiveStride).mpr range.1
  have remainderNonnegative := Int.emod_nonneg multiplier (by omega : stride ≠ 0)
  have remainderUpper := Int.emod_lt_of_pos multiplier positiveStride
  have decomposition := Int.mul_ediv_add_emod multiplier stride
  have upper : multiplier / stride < 2 * b := by
    by_cases enough : 2 * b ≤ multiplier / stride
    · have product := Int.mul_le_mul_of_nonneg_right enough (show 0 ≤ stride by omega)
      rw [Int.mul_comm stride] at decomposition
      omega
    · omega
  have rejected := edge_gap_rejects b stride (multiplier / stride) (multiplier % stride)
    largeB largeStride ⟨lower, upper⟩ ⟨remainderNonnegative, remainderUpper⟩
  simpa only [Int.mul_ediv_add_emod] using rejected

theorem edge_full_width (b : Int) (largeB : 3 ≤ b) :
    32768 * b ≤ edgeModulus b 16000 ∧ edgeModulus b 16000 < 65536 * b := by
  unfold edgeModulus edgeMessage
  omega

theorem pair_multiplier_near_end (value multiplier modulus b : Int)
    (_positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (canonical : 0 ≤ multiplier ∧ multiplier < modulus)
    (before : PrefixAccepted (value * multiplier) modulus b)
    (after : PrefixAccepted ((value + 1) * multiplier) modulus b) :
    multiplier ≤ b - 1 ∨ modulus - b < multiplier := by
  have relation := adjacent_residue value multiplier modulus
  unfold PrefixAccepted at before after
  by_cases under : (value * multiplier) % modulus + multiplier < modulus
  · have unwrapped := Int.emod_eq_of_lt
      (show 0 ≤ (value * multiplier) % modulus + multiplier by omega) under
    rw [relation, unwrapped] at after
    exact Or.inl (by omega)
  · have residueRange : 0 ≤ (value * multiplier) % modulus + multiplier - modulus ∧
        (value * multiplier) % modulus + multiplier - modulus < modulus := by omega
    have wrapped : ((value * multiplier) % modulus + multiplier) % modulus =
        (value * multiplier) % modulus + multiplier - modulus := by
      calc
        _ = ((value * multiplier) % modulus + multiplier - modulus) % modulus := by
          simp only [Int.sub_emod, Int.emod_self, Int.sub_zero, Int.emod_emod]
        _ = _ := Int.emod_eq_of_lt residueRange.1 residueRange.2
    rw [relation, wrapped] at after
    exact Or.inr (by omega)

theorem reflected_multiplier (value multiplier modulus : Int) :
    (value * (modulus - multiplier)) % modulus = ((-value) * multiplier) % modulus := by
  have decomposition : value * (modulus - multiplier) = (-value) * multiplier + value * modulus := by
    rw [Int.mul_sub, Int.neg_mul]
    omega
  rw [decomposition, Int.add_mul_emod_self_right]

/-- On a genuinely wide modulus, inclusion of the entire prefix interval in
    itself has no nonidentity multiplicative stabilizer. -/
theorem prefix_inclusion_forces_identity (multiplier modulus b : Int)
    (largeB : 2 ≤ b) (wide : 6 * b ≤ modulus)
    (canonical : 0 ≤ multiplier ∧ multiplier < modulus)
    (preserves : ∀ value, 2 * b ≤ value → value < 3 * b →
      PrefixAccepted (value * multiplier) modulus b) : multiplier = 1 := by
  have first := preserves (2 * b) (Int.le_refl _) (by omega)
  have second := preserves (2 * b + 1) (by omega) (by omega)
  have positive : 0 < multiplier := by
    by_cases zero : multiplier = 0
    · simp only [zero, Int.mul_zero, Int.zero_emod, PrefixAccepted] at first
      omega
    · omega
  have endpoints := pair_multiplier_near_end (2 * b) multiplier modulus b
    (by omega) (by omega) canonical first second
  rcases endpoints with small | negative
  · have every : ∀ offset : Nat, offset ≤ (b - 1).toNat →
        PrefixAccepted ((2 * b + (offset : Int)) * multiplier) modulus b := by
      intro offset bound
      exact preserves _ (by omega) (by omega)
    have bounded := consecutive_diameter_bound (2 * b) multiplier modulus b (b - 1).toNat
      (by omega) (by omega) positive (by omega) every
    have cast : ((b - 1).toNat : Int) = b - 1 := by omega
    rw [cast] at bounded
    by_cases one : multiplier = 1
    · exact one
    · have scaled := Int.mul_le_mul_of_nonneg_left
        (show 2 ≤ multiplier by omega) (show 0 ≤ b - 1 by omega)
      omega
  · let opposite := modulus - multiplier
    have oppositePositive : 0 < opposite := by dsimp only [opposite]; omega
    have oppositeSmall : opposite ≤ b - 1 := by dsimp only [opposite]; omega
    have equal : multiplier = modulus - opposite := by dsimp only [opposite]; omega
    have every : ∀ offset : Nat, offset ≤ (b - 1).toNat →
        PrefixAccepted ((-(3 * b - 1) + (offset : Int)) * opposite) modulus b := by
      intro offset bound
      have kept := preserves (3 * b - 1 - (offset : Int)) (by omega) (by omega)
      unfold PrefixAccepted at kept ⊢
      rw [equal, reflected_multiplier] at kept
      have value : -(3 * b - 1 - (offset : Int)) = -(3 * b - 1) + (offset : Int) := by omega
      simpa only [value] using kept
    have bounded := consecutive_diameter_bound (-(3 * b - 1)) opposite modulus b (b - 1).toNat
      (by omega) (by omega) oppositePositive (by omega) every
    have cast : ((b - 1).toNat : Int) = b - 1 := by omega
    rw [cast] at bounded
    have one : opposite = 1 := by
      by_cases one : opposite = 1
      · exact one
      · have scaled := Int.mul_le_mul_of_nonneg_left
          (show 2 ≤ opposite by omega) (show 0 ≤ b - 1 by omega)
        omega
    rw [one] at equal
    unfold PrefixAccepted at first
    rw [equal, reflected_multiplier, Int.mul_one] at first
    have canonicalNegative : 0 ≤ modulus - 2 * b ∧ modulus - 2 * b < modulus := by omega
    have reflected : (-(2 * b)) % modulus = modulus - 2 * b := by
      calc
        _ = (modulus - 2 * b) % modulus := Int.neg_emod_eq_sub_emod
        _ = _ := Int.emod_eq_of_lt canonicalNegative.1 canonicalNegative.2
    rw [reflected] at first
    omega

theorem inverse_query_residue (message inverse value modulus : Int)
    (inverseLaw : (message * inverse) % modulus = 1)
    (canonical : 0 ≤ value ∧ value < modulus) :
    (message * ((inverse * value) % modulus)) % modulus = value := by
  calc
    _ = (message * (inverse * value)) % modulus := by simp only [Int.mul_emod, Int.emod_emod]
    _ = ((message * inverse) * value) % modulus := by rw [Int.mul_assoc]
    _ = value % modulus := by rw [Int.mul_emod, inverseLaw, Int.one_mul, Int.emod_emod]
    _ = value := Int.emod_eq_of_lt canonical.1 canonical.2

/-- Querying only truth-accepted residues already separates every canonical
    rival on this domain. This is identifiability, not source-loop coverage. -/
theorem full_positive_period_identifies (message rival inverse modulus b : Int)
    (largeB : 2 ≤ b) (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (inverseLaw : (message * inverse) % modulus = 1)
    (compatible : ∀ multiplier, 1 ≤ multiplier → multiplier < modulus →
      PrefixAccepted (message * multiplier) modulus b →
        PrefixAccepted (rival * multiplier) modulus b) : message = rival := by
  let ratio := (rival * inverse) % modulus
  have positiveModulus : 0 < modulus := by omega
  have ratioCanonical : 0 ≤ ratio ∧ ratio < modulus :=
    ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ positiveModulus⟩
  have preserves : ∀ value, 2 * b ≤ value → value < 3 * b →
      PrefixAccepted (value * ratio) modulus b := by
    intro value lower upper
    let multiplier := (inverse * value) % modulus
    have residual := inverse_query_residue message inverse value modulus inverseLaw ⟨by omega, by omega⟩
    have truth : PrefixAccepted (message * multiplier) modulus b := by
      unfold PrefixAccepted
      rw [residual]
      exact ⟨lower, upper⟩
    have nonnegative : 0 ≤ multiplier := Int.emod_nonneg _ (by omega)
    have below : multiplier < modulus := Int.emod_lt_of_pos _ positiveModulus
    have positive : 1 ≤ multiplier := by
      by_cases zero : multiplier = 0
      · rw [zero] at truth
        simp only [PrefixAccepted, Int.mul_zero, Int.zero_emod] at truth
        omega
      · omega
    have accepted := compatible multiplier positive below truth
    have same : (rival * multiplier) % modulus = (value * ratio) % modulus := by
      change (rival * ((inverse * value) % modulus)) % modulus =
        (value * ((rival * inverse) % modulus)) % modulus
      calc
        _ = ((rival * inverse) * value) % modulus := by
          simp only [Int.mul_emod, Int.emod_emod, Int.mul_assoc]
        _ = (value * (rival * inverse)) % modulus := by rw [Int.mul_comm (rival * inverse)]
        _ = _ := by simp only [Int.mul_emod, Int.emod_emod]
    unfold PrefixAccepted at accepted ⊢
    rwa [same] at accepted
  have ratioOne := prefix_inclusion_forces_identity ratio modulus b largeB wide ratioCanonical preserves
  have identity : (rival * inverse) % modulus = 1 := ratioOne
  have cancelMessage : ((rival * inverse) * message) % modulus = message := by
    rw [Int.mul_emod, identity, Int.one_mul, Int.emod_emod,
      Int.emod_eq_of_lt canonicalMessage.1 canonicalMessage.2]
  have cancelRival : ((rival * inverse) * message) % modulus = rival := by
    have swapped : (inverse * message) % modulus = 1 := by simpa only [Int.mul_comm inverse message] using inverseLaw
    rw [Int.mul_assoc, Int.mul_emod, swapped, Int.mul_one, Int.emod_emod,
      Int.emod_eq_of_lt canonicalRival.1 canonicalRival.2]
  omega

end Cryptopals.PaddingSearchBoundary
