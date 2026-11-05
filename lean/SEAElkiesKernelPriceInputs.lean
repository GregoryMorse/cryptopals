import SEAElkiesOriginalImageInputs
import SEAElkiesKernelPointWork
import SEASeriesReductionWork

set_option autoImplicit false
set_option Elab.async false

/-! Canonical-size kernel coefficients derive a fixed original-curve
height. A symbolic p-valued array is used only to price that shape: it is
never used as a curve kernel or executed by the curve algorithm. -/
namespace Cryptopals.SEAElkiesKernelPriceInputs

open SEAElkiesOriginalImageInputs

def parameterHeight (p : Nat) (a b : Int) : Nat := max p.size (max a.natAbs.size b.natAbs.size)+1

def pricingLow (p degree : Nat) : List Int := List.replicate degree (p : Int)

def pricingKernel (p degree : Nat) : List Int := pricingLow p degree++[1]

theorem cell_bits_bound (values : List Int) (bits : Nat) (bounded : SEASeriesReductionWork.Bounded values bits) :
    cellBits values≤bits := by
  induction values with
  | nil => exact Nat.zero_le _
  | cons head tail ih =>
      have first := bounded head List.mem_cons_self
      have later := ih (fun value member => bounded value (List.mem_cons_of_mem head member))
      change max head.natAbs.size (cellBits tail)≤bits
      exact max_le first later

theorem one_bits (p : Nat) (positive : 0<p) : (1 : Int).natAbs.size≤p.size := by
  exact Nat.size_le_size (Nat.succ_le_of_lt positive)

theorem appended_bound (p : Nat) (positive : 0<p) (low : List Int)
    (bounded : SEASeriesReductionWork.Bounded low p.size) : SEASeriesReductionWork.Bounded (low++[1]) p.size := by
  intro value member
  rcases List.mem_append.mp member with inside|inside
  · exact bounded value inside
  · rw [List.mem_singleton] at inside
    subst value
    exact one_bits p positive

theorem height_exact (p : Nat) (positive : 0<p) (a b : Int) (low : List Int)
    (bounded : SEASeriesReductionWork.Bounded low p.size) : height p a b low 1 none=parameterHeight p a b := by
  have cells := cell_bits_bound (low++[1]) p.size (appended_bound p positive low bounded)
  change max p.size (max a.natAbs.size (max b.natAbs.size (max (cellBits (low++[1])) 0)))+1=parameterHeight p a b
  unfold parameterHeight
  omega

theorem pricing_length (p degree : Nat) : (pricingLow p degree).length=degree := List.length_replicate

theorem pricing_bounded (p degree : Nat) : SEASeriesReductionWork.Bounded (pricingLow p degree) p.size := by
  intro value member
  have equal := (List.mem_replicate.mp member).2
  subst value
  simp

theorem pricing_positive (p degree : Nat) (positive : 0<degree) : 0<(pricingLow p degree).length := by
  rw [pricing_length]
  exact positive

theorem pricing_kernel_length (p degree : Nat) : (pricingKernel p degree).length=degree+1 := by
  simp only [pricingKernel,List.length_append,pricing_length,List.length_singleton]

theorem pricing_dropLast (p degree : Nat) : (pricingKernel p degree).dropLast=pricingLow p degree := by
  simp [pricingKernel]

theorem pricing_input_bits (p degree : Nat) (positive : 0<p) (degreePositive : 0<degree) :
    SEAElkiesKernelPointWork.inputBits (pricingLow p degree) 1=p.size := by
  have upper := cell_bits_bound (pricingLow p degree++[1]) p.size
    (appended_bound p positive _ (pricing_bounded p degree))
  have member : (p : Int)∈pricingLow p degree++[1] :=
    List.mem_append_left _ (List.mem_replicate.mpr ⟨by omega,rfl⟩)
  have lower := member_bits _ (p : Int) member
  simp only [Int.natAbs_natCast] at lower
  exact Nat.le_antisymm upper lower

theorem bounded_input_bits (p : Nat) (positive : 0<p) (low : List Int)
    (bounded : SEASeriesReductionWork.Bounded low p.size) : SEAElkiesKernelPointWork.inputBits low 1≤p.size :=
  cell_bits_bound (low++[1]) p.size (appended_bound p positive low bounded)

theorem equal_width (left right : List Int) (length : left.length=right.length) : width left none=width right none := by
  simp only [width,rootValues,Option.getD_none,List.length_nil,length]

end Cryptopals.SEAElkiesKernelPriceInputs
