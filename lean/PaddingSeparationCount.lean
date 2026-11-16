import PaddingSearchBoundary

set_option autoImplicit false

namespace Cryptopals.PaddingSeparationCount
open PaddingIntervals PaddingOracleHostRefine PaddingSearchBoundary

instance (value modulus b : Int) : Decidable (PrefixAccepted value modulus b) := by
  unfold PrefixAccepted
  infer_instance

theorem addition_gap_rejects (value difference modulus b : Int)
    (_positiveB : 0 < b) (_wide : 3 * b ≤ modulus)
    (inside : 2 * b ≤ value ∧ value < 3 * b)
    (gap : b ≤ difference ∧ difference ≤ modulus - b) :
    ¬PrefixAccepted (value + difference) modulus b := by
  intro accepted
  unfold PrefixAccepted at accepted
  by_cases under : value + difference < modulus
  · rw [Int.emod_eq_of_lt (by omega) under] at accepted
    omega
  · have canonical : 0 ≤ value + difference - modulus ∧
        value + difference - modulus < modulus := by omega
    have wrapped : (value + difference) % modulus = value + difference - modulus := by
      calc
        _ = (value + difference - modulus) % modulus := by
          simp only [Int.sub_emod, Int.emod_self, Int.sub_zero, Int.emod_emod]
        _ = _ := Int.emod_eq_of_lt canonical.1 canonical.2
    rw [wrapped] at accepted
    omega

theorem modular_gap_forbids_pair (value multiplier shift modulus b : Int)
    (positiveB : 0 < b) (wide : 3 * b ≤ modulus)
    (gap : b ≤ (shift * multiplier) % modulus ∧
      (shift * multiplier) % modulus ≤ modulus - b) :
    ¬(PrefixAccepted (value * multiplier) modulus b ∧
      PrefixAccepted ((value + shift) * multiplier) modulus b) := by
  intro accepted
  have rejected := addition_gap_rejects ((value * multiplier) % modulus)
    ((shift * multiplier) % modulus) modulus b positiveB wide accepted.1 gap
  apply rejected
  unfold PrefixAccepted at accepted ⊢
  have relation : ((value + shift) * multiplier) % modulus =
      ((value * multiplier) % modulus + (shift * multiplier) % modulus) % modulus := by
    simp only [Int.add_mul, Int.add_emod, Int.emod_emod]
  simpa only [relation] using accepted.2

theorem small_multiplier_shift (multiplier b : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (small : 2 ≤ multiplier ∧ multiplier < b) :
    ∃ shift, 0 < shift ∧ 2 * shift ≤ b ∧
      b ≤ shift * multiplier ∧ shift * multiplier < 2 * b := by
  let shift := ceilDiv b multiplier
  have positive := PaddingSourceController.ceil_positive b multiplier (by omega) (by omega)
  have lower := (ceiling_division b multiplier shift (by omega)).mp (Int.le_refl _)
  have notBefore : ¬b ≤ (shift - 1) * multiplier := by
    intro before
    have impossible := (ceiling_division b multiplier (shift - 1) (by omega)).mpr before
    change shift ≤ shift - 1 at impossible
    omega
  have half := Int.mul_ediv_add_emod b 2
  rw [even] at half
  have scaled := Int.mul_le_mul_of_nonneg_left small.1 (show 0 ≤ b / 2 by omega)
  have upper : shift ≤ b / 2 :=
    (ceiling_division b multiplier (b / 2) (by omega)).mpr (by omega)
  rw [Int.sub_mul, Int.one_mul] at notBefore
  exact ⟨shift, positive, by omega, lower, by omega⟩

theorem negative_one_rejects (value modulus b : Int)
    (_positiveB : 0 < b) (wide : 6 * b ≤ modulus)
    (inside : 2 * b ≤ value ∧ value < 3 * b) :
    ¬PrefixAccepted (value * (modulus - 1)) modulus b := by
  intro accepted
  unfold PrefixAccepted at accepted
  rw [reflected_multiplier, Int.mul_one, Int.neg_emod_eq_sub_emod,
    Int.emod_eq_of_lt (by omega : 0 ≤ modulus - value) (by omega)] at accepted
  omega

/-- A forbidden shift of at most half the prefix width exists for every
    nonidentity residue. This yields a uniform overlap bound by translation. -/
theorem forbidden_shift (multiplier modulus b : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ modulus)
    (canonical : 0 ≤ multiplier ∧ multiplier < modulus) (nonidentity : multiplier ≠ 1) :
    ∃ shift, 0 < shift ∧ 2 * shift ≤ b ∧
      ∀ value, 2 * b ≤ value → value < 3 * b →
        2 * b ≤ value + shift → value + shift < 3 * b →
        ¬(PrefixAccepted (value * multiplier) modulus b ∧
          PrefixAccepted ((value + shift) * multiplier) modulus b) := by
  by_cases zero : multiplier = 0
  · refine ⟨1, by omega, by omega, ?_⟩
    intro value _ _ _ _ accepted
    simp only [zero, PrefixAccepted, Int.mul_zero, Int.zero_emod] at accepted
    omega
  by_cases negative : multiplier = modulus - 1
  · refine ⟨1, by omega, by omega, ?_⟩
    intro value lower upper _ _ accepted
    rw [negative] at accepted
    exact negative_one_rejects value modulus b (by omega) wide ⟨lower, upper⟩ accepted.1
  have width : 3 * b ≤ modulus := by omega
  by_cases small : multiplier < b
  · obtain ⟨shift, positive, half, lower, upper⟩ :=
      small_multiplier_shift multiplier b largeB even ⟨by omega, small⟩
    have gap : b ≤ (shift * multiplier) % modulus ∧
        (shift * multiplier) % modulus ≤ modulus - b := by
      rw [Int.emod_eq_of_lt (by omega) (by omega)]
      omega
    exact ⟨shift, positive, half, fun value _ _ _ _ =>
      modular_gap_forbids_pair value multiplier shift modulus b (by omega) width gap⟩
  by_cases nearEnd : modulus - b < multiplier
  · let opposite := modulus - multiplier
    have oppositeSmall : 2 ≤ opposite ∧ opposite < b := by dsimp only [opposite]; omega
    obtain ⟨shift, positive, half, lower, upper⟩ :=
      small_multiplier_shift opposite b largeB even oppositeSmall
    have equal : multiplier = modulus - opposite := by dsimp only [opposite]; omega
    have residue : (shift * multiplier) % modulus = modulus - shift * opposite := by
      rw [equal, reflected_multiplier, Int.neg_mul, Int.neg_emod_eq_sub_emod,
        Int.emod_eq_of_lt (by omega) (by omega)]
    have gap : b ≤ (shift * multiplier) % modulus ∧
        (shift * multiplier) % modulus ≤ modulus - b := by rw [residue]; omega
    exact ⟨shift, positive, half, fun value _ _ _ _ =>
      modular_gap_forbids_pair value multiplier shift modulus b (by omega) width gap⟩
  · have gap : b ≤ (1 * multiplier) % modulus ∧
        (1 * multiplier) % modulus ≤ modulus - b := by
      rw [Int.one_mul, Int.emod_eq_of_lt canonical.1 canonical.2]
      omega
    exact ⟨1, by omega, by omega, fun value _ _ _ _ =>
      modular_gap_forbids_pair value multiplier 1 modulus b (by omega) width gap⟩

theorem int_range_nodup (lower upper : Int) : (intRange lower upper).Nodup := by
  change ((List.range (upper - lower + 1).toNat).map
    (fun index : Nat => lower + (index : Int))).Pairwise (· ≠ ·)
  apply List.pairwise_map.mpr
  exact List.nodup_range.imp (by intro first second different equal; apply different; omega)

def overlap (multiplier modulus b : Int) : List Int :=
  (intRange (2 * b) (3 * b - 1)).filter (fun value => decide (PrefixAccepted (value * multiplier) modulus b))

theorem overlap_mem (value multiplier modulus b : Int) :
    value ∈ overlap multiplier modulus b ↔
      2 * b ≤ value ∧ value < 3 * b ∧ PrefixAccepted (value * multiplier) modulus b := by
  simp only [overlap, List.mem_filter, intRange_mem]
  constructor
  · intro member
    exact ⟨member.1.1, by have upper := member.1.2; omega, of_decide_eq_true member.2⟩
  · intro member
    exact ⟨⟨member.1, by have upper := member.2.1; omega⟩, by simp [member.2.2]⟩

theorem overlap_nodup (multiplier modulus b : Int) : (overlap multiplier modulus b).Nodup :=
  (int_range_nodup _ _).filter _

/-- At most three quarters of the true prefix residues can also satisfy a
    fixed wrong multiplicative candidate. All constants are exact integers. -/
theorem overlap_three_quarters (multiplier modulus b : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ modulus)
    (canonical : 0 ≤ multiplier ∧ multiplier < modulus) (nonidentity : multiplier ≠ 1) :
    4 * ((overlap multiplier modulus b).length : Int) ≤ 3 * b := by
  obtain ⟨shift, positive, half, forbidden⟩ := forbidden_shift multiplier modulus b
    largeB even wide canonical nonidentity
  have original := overlap_nodup multiplier modulus b
  have translated : ((overlap multiplier modulus b).map (fun value => value + shift)).Nodup := by
    apply List.pairwise_map.mpr
    exact original.imp (by intro first second different equal; apply different; omega)
  have combined : ((overlap multiplier modulus b) ++
      (overlap multiplier modulus b).map (fun value => value + shift)).Nodup := by
    apply List.nodup_append.mpr
    refine ⟨original, translated, ?_⟩
    intro first firstMember second secondMember equal
    obtain ⟨value, member, same⟩ := List.mem_map.mp secondMember
    have before := (overlap_mem value multiplier modulus b).mp member
    have after := (overlap_mem first multiplier modulus b).mp firstMember
    have location : first = value + shift := by omega
    apply forbidden value before.1 before.2.1 (by omega) (by omega)
    exact ⟨before.2.2, by simpa only [← location] using after.2.2⟩
  have subset : (overlap multiplier modulus b) ++
      (overlap multiplier modulus b).map (fun value => value + shift) ⊆
        intRange (2 * b) (3 * b - 1 + shift) := by
    intro value member
    apply (intRange_mem _ _ _).mpr
    rcases List.mem_append.mp member with before | after
    · have limits := (overlap_mem value multiplier modulus b).mp before
      omega
    · obtain ⟨originalValue, originalMember, same⟩ := List.mem_map.mp after
      have limits := (overlap_mem originalValue multiplier modulus b).mp originalMember
      omega
  have counted := combined.length_le_of_subset subset
  simp only [List.length_append, List.length_map, intRange, List.length_range] at counted
  omega

def rejectedValues (multiplier modulus b : Int) : List Int :=
  (intRange (2 * b) (3 * b - 1)).filter
    (fun value => !(decide (PrefixAccepted (value * multiplier) modulus b)))

theorem rejected_mem (value multiplier modulus b : Int) :
    value ∈ rejectedValues multiplier modulus b ↔
      2 * b ≤ value ∧ value < 3 * b ∧ ¬PrefixAccepted (value * multiplier) modulus b := by
  simp only [rejectedValues, List.mem_filter, intRange_mem]
  constructor
  · intro member
    refine ⟨member.1.1, by have upper := member.1.2; omega, ?_⟩
    intro accepted
    simp only [accepted, decide_true, Bool.not_true, Bool.false_eq_true] at member
    exact member.2
  · intro member
    exact ⟨⟨member.1, by have upper := member.2.1; omega⟩, by simp [member.2.2]⟩

theorem filter_partition (values : List Int) (predicate : Int → Bool) :
    (values.filter predicate).length + (values.filter (fun value => !(predicate value))).length =
      values.length := by
  induction values with
  | nil => rfl
  | cons head rest ih =>
    cases result : predicate head <;> simp [result] <;> omega

theorem overlap_rejected_partition (multiplier modulus b : Int) :
    (overlap multiplier modulus b).length + (rejectedValues multiplier modulus b).length = b.toNat := by
  have partition := filter_partition (intRange (2 * b) (3 * b - 1))
    (fun value => decide (PrefixAccepted (value * multiplier) modulus b))
  have size : (intRange (2 * b) (3 * b - 1)).length = b.toNat := by
    simp only [intRange, List.length_map, List.length_range]
    congr 1
    omega
  exact partition.trans size

theorem query_rival_residue (rival inverse value modulus : Int) :
    (rival * ((inverse * value) % modulus)) % modulus =
      (value * ((rival * inverse) % modulus)) % modulus := by
  calc
    _ = ((rival * inverse) * value) % modulus := by
      simp only [Int.mul_emod, Int.emod_emod, Int.mul_assoc]
    _ = (value * (rival * inverse)) % modulus := by rw [Int.mul_comm (rival * inverse)]
    _ = _ := by simp only [Int.mul_emod, Int.emod_emod]

theorem inverse_ratio_identifies (message rival inverse modulus : Int)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (inverseLaw : (message * inverse) % modulus = 1)
    (ratioOne : (rival * inverse) % modulus = 1) : message = rival := by
  have cancelMessage : ((rival * inverse) * message) % modulus = message := by
    rw [Int.mul_emod, ratioOne, Int.one_mul, Int.emod_emod,
      Int.emod_eq_of_lt canonicalMessage.1 canonicalMessage.2]
  have cancelRival : ((rival * inverse) * message) % modulus = rival := by
    have swapped : (inverse * message) % modulus = 1 := by simpa only [Int.mul_comm inverse message] using inverseLaw
    rw [Int.mul_assoc, Int.mul_emod, swapped, Int.mul_one, Int.emod_emod,
      Int.emod_eq_of_lt canonicalRival.1 canonicalRival.2]
  omega

def separatingQueries (message rival modulus b : Int) : List Int :=
  (intRange 1 modulus).filter (fun multiplier => decide
    (PrefixAccepted (message * multiplier) modulus b ∧
      ¬PrefixAccepted (rival * multiplier) modulus b))

theorem rejected_preimages_nodup (message multiplier inverse modulus b : Int)
    (_positiveB : 0 < b) (wide : 3 * b ≤ modulus)
    (inverseLaw : (message * inverse) % modulus = 1) :
    ((rejectedValues multiplier modulus b).map (fun value => (inverse * value) % modulus)).Nodup := by
  have original : (rejectedValues multiplier modulus b).Nodup := (int_range_nodup _ _).filter _
  apply List.pairwise_map.mpr
  apply List.Pairwise.imp_of_mem ?_ original
  intro first second firstMember secondMember different equal
  have firstBounds := (rejected_mem first multiplier modulus b).mp firstMember
  have secondBounds := (rejected_mem second multiplier modulus b).mp secondMember
  have same := congrArg (fun query => (message * query) % modulus) equal
  rw [inverse_query_residue message inverse first modulus inverseLaw ⟨by omega, by omega⟩,
    inverse_query_residue message inverse second modulus inverseLaw ⟨by omega, by omega⟩] at same
  exact different same

theorem rejected_preimages_subset (message rival inverse modulus b : Int)
    (positiveB : 0 < b) (wide : 3 * b ≤ modulus)
    (inverseLaw : (message * inverse) % modulus = 1) :
    (rejectedValues ((rival * inverse) % modulus) modulus b).map
        (fun value => (inverse * value) % modulus) ⊆ separatingQueries message rival modulus b := by
  intro multiplier member
  obtain ⟨value, valueMember, same⟩ := List.mem_map.mp member
  have properties := (rejected_mem value ((rival * inverse) % modulus) modulus b).mp valueMember
  have canonical : 0 ≤ value ∧ value < modulus := by omega
  have positiveModulus : 0 < modulus := by omega
  have truth : PrefixAccepted (message * multiplier) modulus b := by
    rw [← same]
    unfold PrefixAccepted
    rw [inverse_query_residue message inverse value modulus inverseLaw canonical]
    exact ⟨properties.1, properties.2.1⟩
  have rejected : ¬PrefixAccepted (rival * multiplier) modulus b := by
    intro accepted
    apply properties.2.2
    rw [← same] at accepted
    unfold PrefixAccepted at accepted ⊢
    rwa [query_rival_residue] at accepted
  have nonnegative : 0 ≤ multiplier := by rw [← same]; exact Int.emod_nonneg _ (by omega)
  have below : multiplier < modulus := by rw [← same]; exact Int.emod_lt_of_pos _ positiveModulus
  have positive : 1 ≤ multiplier := by
    by_cases zero : multiplier = 0
    · rw [zero] at truth
      simp only [PrefixAccepted, Int.mul_zero, Int.zero_emod] at truth
      omega
    · omega
  apply List.mem_filter.mpr
  exact ⟨(intRange_mem _ _ _).mpr ⟨positive, by omega⟩, by simp [truth, rejected]⟩

/-- A uniform multiplier has at least B/(4n) chance to distinguish each
    fixed canonical rival, using only exact modular interval counting. -/
theorem uniform_query_separation_count (message rival inverse modulus b : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus) (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1) :
    b ≤ 4 * ((separatingQueries message rival modulus b).length : Int) := by
  let ratio := (rival * inverse) % modulus
  have canonical : 0 ≤ ratio ∧ ratio < modulus :=
    ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ (by omega)⟩
  have nonidentity : ratio ≠ 1 := by
    intro one
    exact different (inverse_ratio_identifies message rival inverse modulus canonicalMessage canonicalRival inverseLaw one)
  have bounded := overlap_three_quarters ratio modulus b largeB even wide canonical nonidentity
  have partition := overlap_rejected_partition ratio modulus b
  have lower := (rejected_preimages_nodup message ratio inverse modulus b (by omega) (by omega) inverseLaw).length_le_of_subset
    (rejected_preimages_subset message rival inverse modulus b (by omega) (by omega) inverseLaw)
  simp only [List.length_map] at lower
  omega

theorem byte_width_separation_block (message rival inverse modulus b : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ modulus)
    (byteWidth : modulus < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus) (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1) :
    modulus.toNat ≤ (4 * 256 ^ 2) * (separatingQueries message rival modulus b).length := by
  have separated := uniform_query_separation_count message rival inverse modulus b
    largeB even wide canonicalMessage canonicalRival different inverseLaw
  have block : 4 * 256 ^ 2 = (262144 : Nat) := by decide
  rw [block]
  omega

end Cryptopals.PaddingSeparationCount
