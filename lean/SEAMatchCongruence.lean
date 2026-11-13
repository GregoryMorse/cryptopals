import SEAMatchCandidateWork

set_option autoImplicit false
set_option Elab.async false

/-! Every source-generated signed pair satisfies the literal retained
restriction assertions. This is independent of the group collision and
does not assume a successful Hasse check or a distinguished true trace. -/
namespace Cryptopals.SEAMatchCongruence

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59
open SEAControllerSignedIndices SEAControllerCompositeInverse59 SEACrtPreparationProgram

theorem drop_multiple (trace base other ell left right : Int) :
    (trace+base*(other*left+ell*right)) % ell = (trace+(base*other)*left) % ell := by
  have same : trace+base*(other*left+ell*right) = (trace+(base*other)*left)+ell*(base*right) := by ring
  rw [same]
  simp only [Int.add_emod, Int.mul_emod, Int.emod_self, zero_mul, Int.zero_emod, add_zero, Int.emod_emod]

theorem observation_divides_product (observations : List Observation)
    (positive : ∀ item ∈ observations, 0 < item.ell) (item : Observation) (member : item ∈ observations) :
    item.ell ∣ (product observations : Int) := by
  induction observations with
  | nil => cases member
  | cons head rest ih =>
      rcases List.mem_cons.mp member with same | later
      · subst item
        refine ⟨(product rest : Int), ?_⟩
        change ((head.ell.toNat*product rest : Nat) : Int) = _
        rw [Nat.cast_mul, Int.toNat_of_nonneg (by have := positive head List.mem_cons_self; omega)]
      · obtain ⟨factor, same⟩ := ih (fun item member => positive item (List.mem_cons_of_mem head member)) later
        refine ⟨(head.ell.toNat : Int)*factor, ?_⟩
        change ((head.ell.toNat*product rest : Nat) : Int) = _
        rw [Nat.cast_mul, same]
        ring

theorem retains_of_congruent (source value : Int) (observations : List Observation)
    (positive : ∀ item ∈ observations, 0 < item.ell)
    (retained : ∀ item ∈ observations, Retains source item)
    (same : value ≡ source [ZMOD (product observations : Int)]) :
    ∀ item ∈ observations, Retains value item := by
  intro item member
  have small := same.of_dvd (observation_divides_product observations positive item member)
  refine ⟨(retained item member).1, ?_⟩
  rw [small.eq]
  exact (retained item member).2

theorem ready_positives (observations : List Observation) (modulus : Nat) (ready : PrimeReady observations modulus) :
    ∀ item ∈ observations, 0 < item.ell := by
  induction observations generalizing modulus with
  | nil => simp
  | cons head rest ih =>
      intro item member
      rcases List.mem_cons.mp member with same | later
      · subst item
        exact ready.1
      · exact ih (modulus*head.ell.toNat) ready.2.2.2 item later

theorem generated_checks (trace : Int) (base : Nat) (observations : List Observation)
    (basePositive : 0 < base) (ready : PrimeReady observations base) (canonical : SEAMatchRestrictionWork.Canonical observations)
    (left right : Int)
    (leftMember : left ∈ (sourceState trace base (groups observations)).lefts)
    (rightMember : right ∈ (sourceState trace base (groups observations)).rights) :
    SEAMatchRestrictionWork.Checks
      (trace+(base : Int)*((product (groups observations).right : Int)*left+
        (product (groups observations).left : Int)*right)) observations := by
  obtain ⟨leftReady, rightReady, leftCoprime, rightCoprime⟩ := group_domains observations base ready
  have lp := ready_product_positive _ 1 leftReady
  have rp := ready_product_positive _ 1 rightReady
  have leftPositive := ready_positives _ 1 leftReady
  have rightPositive := ready_positives _ 1 rightReady
  have leftLaw := inverse_correct ((base*product (groups observations).right : Nat) : Int)
    (product (groups observations).left) (by positivity) (by exact_mod_cast lp)
    (by simpa only [Int.natAbs_natCast] using leftCoprime)
  have rightLaw := inverse_correct ((base*product (groups observations).left : Nat) : Int)
    (product (groups observations).right) (by positivity) (by exact_mod_cast rp)
    (by simpa only [Int.natAbs_natCast] using rightCoprime)
  dsimp only [sourceState, SEAControllerMatchScan.leftRepresentatives] at leftMember
  obtain ⟨leftValue, leftValueMember, leftEqual⟩ := List.mem_map.mp leftMember
  dsimp only [sourceState, SEAControllerMatchScan.rightRepresentatives] at rightMember
  obtain ⟨rightValue, rightValueMember, rightPair⟩ := List.mem_flatMap.mp rightMember
  have leftMatched := left_index_matches_value leftValue trace ((base*product (groups observations).right : Nat) : Int)
    (inverse ((base*product (groups observations).right : Nat) : Int) (product (groups observations).left))
    (product (groups observations).left) leftLaw
  have rightMatched := right_index_matches_value rightValue trace ((base*product (groups observations).left : Nat) : Int)
    (inverse ((base*product (groups observations).left : Nat) : Int) (product (groups observations).right))
    (product (groups observations).right) rightLaw
  simp only [Nat.cast_mul] at leftMatched rightMatched leftEqual rightPair
  have rightCongruent : right ≡ rightIndex rightValue trace ((base*product (groups observations).left : Nat) : Int)
      (inverse ((base*product (groups observations).left : Nat) : Int) (product (groups observations).right))
      (product (groups observations).right) [ZMOD (product (groups observations).right : Int)] := by
    simp only [Nat.cast_mul]
    simp only [List.mem_cons, List.not_mem_nil, or_false] at rightPair
    rcases rightPair with same | same
    · rw [same]
    · rw [same]
      change (_-_) % _ = _ % _
      simp only [Int.sub_emod, Int.emod_self, sub_zero, Int.emod_emod]
  let candidate := trace+(base : Int)*((product (groups observations).right : Int)*left+
    (product (groups observations).left : Int)*right)
  have leftSame : candidate ≡ leftValue [ZMOD (product (groups observations).left : Int)] := by
    change candidate % _ = _
    dsimp only [candidate]
    rw [drop_multiple]
    simpa only [leftEqual] using leftMatched
  have rightSame : candidate ≡ rightValue [ZMOD (product (groups observations).right : Int)] := by
    have rearranged : candidate = trace+(base : Int)*((product (groups observations).left : Int)*right+
        (product (groups observations).right : Int)*left) := by dsimp only [candidate]; ring
    change candidate % _ = _
    rw [rearranged, drop_multiple]
    have matched := (rightCongruent.mul_left ((base*product (groups observations).left : Nat) : Int)).add_left trace
    have matched' : (trace+((base : Int)*(product (groups observations).left : Int))*right) %
        (product (groups observations).right : Int) =
        (trace+((base : Int)*(product (groups observations).left : Int))*
          rightIndex rightValue trace ((base : Int)*(product (groups observations).left : Int))
            (inverse ((base : Int)*(product (groups observations).left : Int)) (product (groups observations).right))
            (product (groups observations).right)) % (product (groups observations).right : Int) := by
      simpa only [Nat.cast_mul] using matched.eq
    exact matched'.trans rightMatched
  have leftRetained := SEACrtCombinationState.combinations_sound (groups observations).left 1 [0]
    (by omega) leftReady leftValue leftValueMember
  have rightRetained := SEACrtCombinationState.combinations_sound (groups observations).right 1 [0]
    (by omega) rightReady rightValue rightValueMember
  have allLeft := retains_of_congruent leftValue candidate (groups observations).left leftPositive leftRetained leftSame
  have allRight := retains_of_congruent rightValue candidate (groups observations).right rightPositive rightRetained rightSame
  apply SEAMatchRestrictionWork.checks_from_retains _ observations canonical
  intro item member
  have grouped := (groups_valid observations).2.mem_iff.mpr member
  rcases List.mem_append.mp grouped with onLeft | onRight
  · exact allLeft item onLeft
  · exact allRight item onRight

end Cryptopals.SEAMatchCongruence
