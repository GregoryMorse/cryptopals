import SEACrtPreparationWork

set_option autoImplicit false
set_option Elab.async false

/-! Operand widths of every computed signed representative. In particular
the right modulus-one list contains -1 and has the full modulus width. -/
namespace Cryptopals.SEACrtMatchingWidths

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59
open SEAControllerGroupPrecheck SEAControllerSignedIndices SEAControllerCompositeInverse59
open SEACrtPreparationProgram

theorem signed_bits (value : Int) (modulus : Nat) (lower : -(modulus : Int) ≤ value) (upper : value ≤ modulus) :
    value.natAbs.size ≤ modulus.size := by
  have bound : value.natAbs ≤ modulus := by
    cases value with
    | ofNat n =>
        simp only [Int.ofNat_eq_natCast] at lower upper
        change n ≤ modulus
        omega
    | negSucc n => change n + 1 ≤ modulus; omega
  exact Nat.size_le_size bound

theorem left_widths (trace : Int) (base : Nat) (state : GroupState) (positive : 0 < product state.left)
    (value : Int) (member : value ∈ (sourceState trace base state).lefts) : value.natAbs.size ≤ (product state.left).size := by
  dsimp only [sourceState, SEAControllerMatchScan.leftRepresentatives] at member
  obtain ⟨candidate, _, same⟩ := List.mem_map.mp member
  subst value
  have window := left_index_window candidate trace ((base : Int) * product state.right)
    (inverse ((base * product state.right : Nat) : Int) (product state.left)) (product state.left) (by exact_mod_cast positive)
  exact signed_bits _ _ (by omega) (by omega)

theorem right_widths (trace : Int) (base : Nat) (state : GroupState) (positive : 0 < product state.right)
    (value : Int) (member : value ∈ (sourceState trace base state).rights) : value.natAbs.size ≤ (product state.right).size := by
  dsimp only [sourceState, SEAControllerMatchScan.rightRepresentatives] at member
  obtain ⟨candidate, _, pairMember⟩ := List.mem_flatMap.mp member
  have window := right_index_window candidate trace ((base : Int) * product state.left)
    (inverse ((base * product state.left : Nat) : Int) (product state.right)) (product state.right) (by exact_mod_cast positive)
  simp only [List.mem_cons, List.not_mem_nil, or_false] at pairMember
  rcases pairMember with same | same <;> subst value <;> exact signed_bits _ _ (by omega) (by omega)

theorem returned_widths (csharp : Bool) (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat)
    (ready : PrimeReady observations base) (state : State)
    (returned : (compute csharp trace base observations limit).result = some state) :
    state.leftMod = product (groups observations).left ∧ state.rightMod = product (groups observations).right ∧
      (∀ value ∈ state.lefts, value.natAbs.size ≤ state.leftMod.size) ∧
      (∀ value ∈ state.rights, value.natAbs.size ≤ state.rightMod.size) := by
  obtain ⟨leftReady, rightReady, _, _⟩ := group_domains observations base ready
  have leftPositive := ready_product_positive _ 1 leftReady
  have rightPositive := ready_product_positive _ 1 rightReady
  rw [prepared_result csharp trace base observations limit ready] at returned
  split at returned
  · cases returned
  · have same := Option.some.inj returned
    rw [← same]
    exact ⟨rfl, rfl, left_widths trace base (groups observations) leftPositive,
      right_widths trace base (groups observations) rightPositive⟩

end Cryptopals.SEACrtMatchingWidths
