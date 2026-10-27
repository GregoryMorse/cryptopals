import SEAEtaParameters
import SEAEtaE4Schedule
import SEAEtaSubstituteWork

set_option autoImplicit false

/-! Original-input domains for the actual least-s eta parameters. Native
index safety follows from the checked expanded precision; it is not a
premise about already-computed coefficient arrays. -/
namespace Cryptopals.SEAEtaParameterBounds

open SEAEtaParameters

def precision (ell verification : Nat) : Nat := sourceV ell+2+verification
def expanded (ell verification : Nat) : Nat := ell*precision ell verification
def weight (ell stage : Nat) : Nat := stage*sourceV ell/ell

theorem earlier_rejected (ell candidate : Nat) (positive : 0<candidate) (earlier : candidate<sourceS ell) :
    (candidate*(ell-1))%12≠0 := by
  intro accepted
  have := source_s_minimal ell candidate positive accepted
  omega

theorem v_positive (ell : Nat) (domain : 2≤ell) : 0<sourceV ell := by
  have identity := source_v_pole_identity ell
  have positive := Nat.mul_pos (source_s_positive ell) (show 0<ell-1 by omega)
  omega

theorem v_lt (ell : Nat) (positive : 0<ell) : sourceV ell<ell := by
  have identity := source_v_pole_identity ell
  have bound := Nat.mul_le_mul_right (ell-1) (source_s_le_twelve ell)
  have subtraction : ell-1+1=ell := by omega
  nlinarith

theorem precision_positive (ell verification : Nat) : 0<precision ell verification := by unfold precision; omega

theorem precision_covers (ell verification : Nat) : sourceV ell+2≤precision ell verification := by unfold precision; omega

theorem expanded_positive (ell verification : Nat) (positive : 0<ell) : 0<expanded ell verification :=
  Nat.mul_pos positive (precision_positive ell verification)

theorem prefix_inside (ell verification : Nat) (positive : 0<ell) : precision ell verification≤expanded ell verification :=
  Nat.le_mul_of_pos_left _ positive

theorem three_precision (ell verification : Nat) (domain : 3≤ell) : 3*precision ell verification≤expanded ell verification :=
  Nat.mul_le_mul_right _ domain

theorem weight_bound (ell stage : Nat) (positive : 0<ell) (reached : stage≤ell+1) :
    weight ell stage≤sourceV ell := by
  have v := v_lt ell positive
  have product := Nat.mul_le_mul_right (sourceV ell) reached
  have strict : stage*sourceV ell<(sourceV ell+1)*ell := by nlinarith
  have quotient := (Nat.div_lt_iff_lt_mul positive).mpr strict
  exact Nat.lt_succ_iff.mp quotient

theorem weight_zero (ell : Nat) : weight ell 0=0 := by simp only [weight,Nat.zero_mul,Nat.zero_div]

theorem weight_last (ell : Nat) (positive : 0<ell) : weight ell (ell+1)=sourceV ell := by
  have v := v_lt ell positive
  have identity := Nat.mod_add_div ((ell+1)*sourceV ell) ell
  have remainder := Nat.mod_lt ((ell+1)*sourceV ell) positive
  have bound := weight_bound ell (ell+1) positive (le_refl _)
  unfold weight at bound ⊢
  nlinarith

theorem weight_inside (ell verification stage : Nat) (positive : 0<ell) (reached : stage≤ell+1) :
    weight ell stage<precision ell verification := by
  have := weight_bound ell stage positive reached
  have := precision_covers ell verification
  omega

theorem stage_product_inside (ell verification stage : Nat) (positive : 0<ell) (reached : stage≤ell+1) :
    stage*sourceV ell<expanded ell verification := by
  have v := v_lt ell positive
  have retained := precision_covers ell verification
  have product := Nat.mul_le_mul_right (sourceV ell) reached
  unfold expanded
  nlinarith

theorem source_index_inside (ell verification stage n : Nat) (positive : 0<ell)
    (inside : n<precision ell verification) : ell*n+(stage*sourceV ell)%ell<expanded ell verification := by
  have remainder := Nat.mod_lt (stage*sourceV ell) positive
  unfold expanded
  nlinarith

theorem exceptional_guard (ell stage n : Nat) :
    (stage*sourceV ell : Nat)≤(n : Int)-(weight ell stage : Int) ↔ weight ell stage+stage*sourceV ell≤n := by
  omega

theorem exceptional_index (ell verification stage n : Nat) (inside : n<precision ell verification)
    (entered : weight ell stage+stage*sourceV ell≤n) :
    0≤(n : Int)-(weight ell stage : Int)-(stage*sourceV ell : Nat) ∧
      (n : Int)-(weight ell stage : Int)-(stage*sourceV ell : Nat)=((n-(weight ell stage+stage*sourceV ell) : Nat) : Int) ∧
      n-(weight ell stage+stage*sourceV ell)<precision ell verification := by omega

theorem expanded_divisible (ell verification : Nat) : ell∣expanded ell verification := dvd_mul_right _ _

theorem substitution_exit (ell verification : Nat) (positive : 0<ell) :
    SEAEtaSubstituteWork.visits (expanded ell verification) ell*ell=expanded ell verification :=
  SEAEtaSubstituteWork.generator_final_advance _ ell (expanded_positive ell verification positive) positive (expanded_divisible ell verification)

theorem raw_parameter_bound (ell : Nat) : sourceS ell*(ell-1)=12*sourceV ell := (source_v_pole_identity ell).symm

theorem scalar_exponent_bound (ell stage : Nat) (domain : 3≤ell) (reached : stage≤ell+1) :
    sourceS ell*stage≤24*sourceV ell := by
  have less : ell+1≤2*(ell-1) := by omega
  have scaled := Nat.mul_le_mul_left (sourceS ell) (reached.trans less)
  have identity := source_v_pole_identity ell
  nlinarith

theorem native_temporaries (ell verification stage limit : Nat) (domain : 3≤ell) (reached : stage≤ell+1)
    (room : 288≤limit) (allocated : expanded ell verification≤limit) :
    sourceS ell*(ell-1)≤limit ∧ stage*sourceV ell≤limit ∧ sourceS ell*stage≤limit ∧
      ell+2≤limit ∧ 3*precision ell verification≤limit := by
  have positive : 0<ell := by omega
  have v := v_lt ell positive
  have retained := precision_covers ell verification
  have raw := raw_parameter_bound ell
  have si := scalar_exponent_bound ell stage domain reached
  have s := source_s_le_twelve ell
  have stageBound := stage_product_inside ell verification stage positive reached
  have three := three_precision ell verification domain
  have allocation : ell*precision ell verification≤limit := allocated
  constructor
  · by_cases large : 12≤ell
    · nlinarith
    · nlinarith
  constructor
  · omega
  constructor
  · by_cases large : 24≤ell
    · nlinarith
    · have upper := Nat.mul_le_mul s reached
      nlinarith
  constructor
  · nlinarith
  · omega

end Cryptopals.SEAEtaParameterBounds
