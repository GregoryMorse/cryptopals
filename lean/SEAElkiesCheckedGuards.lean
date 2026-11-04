import SEAMembershipHeaderWork
import SchoofCurveGuardWork
import SEAVeluHeadWork

set_option autoImplicit false
set_option Elab.async false

/-! Literal public checked-eigenvalue guards. The two hosts use distinct
fixed multiplication schedules for the same raw discriminant. The shape
guard compares the raw final coefficient with one, without reducing it.
Failed length checks do not read the final cell. -/
namespace Cryptopals.SEAElkiesCheckedGuards

open SchoofCrtStepWork SEAFieldScalarWork SchoofDivisionBaseExpressions

structure Report where
  accepted : Bool
  work : Nat

def operations (csharp : Bool) (a b : Int) : List (Int × Int) :=
  if csharp then [(4,a),(4*a,a),(4*a*a,a),(27,b),(27*b,b),(4*a*a*a,27*b*b)]
  else SchoofCurveGuardWork.operations a b

def curve (csharp : Bool) (p : Nat) (a b : Int) : Report :=
  let raw := SchoofCurveGuardWork.discriminant a b
  let value := normalize csharp p raw
  ⟨decide (value≠0),cost (operations csharp a b) 16+normalizeCost csharp p raw+charge value 0+4⟩

def curveBudget (p parameterBits : Nat) : Nat :=
  6*(2*(3*parameterBits+6)+1)^2+normalizeBudget p (3*parameterBits+6)+(2*p.size+1)^2+20

theorem discriminant_host_formula (a b : Int) :
    SchoofCurveGuardWork.discriminant a b=4*a*a*a+27*b*b := by
  unfold SchoofCurveGuardWork.discriminant
  ring

theorem operations_bounded (csharp : Bool) (a b : Int) (parameterBits : Nat)
    (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    ∀ op ∈ operations csharp a b, op.1.natAbs.size ≤ 3*parameterBits+6 ∧ op.2.natAbs.size ≤ 3*parameterBits+6 := by
  cases csharp
  · exact SchoofCurveGuardWork.operation_bounds a b parameterBits ha hb
  · have first := mixed_product_bits 4 a 3 parameterBits (by decide) ha
    have second := mixed_product_bits (4*a) a (3+parameterBits) parameterBits first ha
    have third := mixed_product_bits (4*a*a) a (3+parameterBits+parameterBits) parameterBits second ha
    have fourth := mixed_product_bits 27 b 5 parameterBits (by decide) hb
    have fifth := mixed_product_bits (27*b) b (5+parameterBits) parameterBits fourth hb
    intro op member
    simp only [operations,ite_true,List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl|rfl|rfl|rfl|rfl|rfl <;> constructor <;> dsimp only [Prod.fst,Prod.snd] <;>
      (try change 3 ≤ 3*parameterBits+6) <;> (try change 5 ≤ 3*parameterBits+6) <;> omega

theorem curve_cost (csharp : Bool) (p parameterBits : Nat) (positive : 0 < p) (a b : Int)
    (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    (curve csharp p a b).work ≤ curveBudget p parameterBits := by
  have all := operations_bounded csharp a b parameterBits ha hb
  have rows := SchoofSubtractionRowWork.sum_map_bound (operations csharp a b)
    (fun op => charge op.1 op.2) ((2*(3*parameterBits+6)+1)^2)
    (fun op member => charge_bound _ _ _ (all op member).1 (all op member).2)
  have raw := SchoofCurveGuardWork.raw_bounds a b parameterBits ha hb
    (SchoofCurveGuardWork.discriminant a b) (by simp [SchoofCurveGuardWork.reachedValues])
  have reduced := normalize_complete_cost csharp p (3*parameterBits+6) positive _ raw
  have compared := charge_bound (normalize csharp p (SchoofCurveGuardWork.discriminant a b)) 0 p.size
    (normalize_bits csharp p positive _) (by simp)
  have length : (operations csharp a b).length=6 := by cases csharp <;> rfl
  rw [length] at rows
  change (List.map (fun op => charge op.1 op.2) (operations csharp a b)).sum+16+
    normalizeCost csharp p (SchoofCurveGuardWork.discriminant a b)+
    charge (normalize csharp p (SchoofCurveGuardWork.discriminant a b)) 0+4 ≤ _
  unfold curveBudget
  omega

theorem curve_accepted_iff (csharp : Bool) (p : Nat) (positive : 0 < p) (a b : Int) :
    (curve csharp p a b).accepted=true ↔ SchoofCurveGuardWork.discriminant a b%(p : Int)≠0 := by
  simp only [curve,decide_eq_true_eq,normalize_exact csharp p positive]

theorem curve_isElliptic (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : 3 < p) (a b : Int)
    (accepted : (curve csharp p a b).accepted=true) :
    (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic := by
  have nonzero := (curve_accepted_iff csharp p (by omega) a b).mp accepted
  have five : 5 ≤ p := by
    have odd := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by omega)
    omega
  apply SchoofCurveGuardWork.accepted_isElliptic p a b
  simp only [SchoofCurveGuardWork.accepts,ite_eq_right (by omega : ¬p < 5),decide_eq_true_eq]
  exact nonzero

def shape (ell : Nat) (kernel : List Int) : Report :=
  let d := (ell-1)/2
  let before := charge ell 1+charge (ell-1 : Nat) 2+charge d 1+charge kernel.length (d+1 : Nat)+10
  if kernel.length=d+1 then
    ⟨decide (kernel.getD (kernel.length-1) 0=1),before+charge kernel.length 1+charge (kernel.getD (kernel.length-1) 0) 1+5⟩
  else ⟨false,before⟩

def shapeBits (ell coefficientBits length : Nat) : Nat := (ell+length+4).size+coefficientBits+4
def shapeBudget (ell coefficientBits length : Nat) : Nat := 6*(2*shapeBits ell coefficientBits length+1)^2+15

theorem shape_accepted_iff (ell : Nat) (kernel : List Int) :
    (shape ell kernel).accepted=true ↔ kernel.length=(ell-1)/2+1 ∧ kernel.getD (kernel.length-1) 0=1 := by
  unfold shape
  dsimp only
  split_ifs <;> simp_all

theorem shape_length_rejection (ell : Nat) (kernel : List Int) (wrong : kernel.length≠(ell-1)/2+1) :
    shape ell kernel=⟨false,charge ell 1+charge (ell-1 : Nat) 2+charge ((ell-1)/2 : Nat) 1+
      charge kernel.length ((ell-1)/2+1 : Nat)+10⟩ := by
  simp only [shape,ite_eq_right wrong]

theorem shape_encoding (ell : Nat) (kernel : List Int) (accepted : (shape ell kernel).accepted=true) :
    kernel.dropLast++[1]=kernel := by
  obtain ⟨length,monic⟩ := (shape_accepted_iff ell kernel).mp accepted
  have nonempty : kernel≠[] := by intro empty; simp only [empty,List.length_nil] at length; omega
  have index : kernel.length-1 < kernel.length := by have := List.length_pos_iff.mpr nonempty; omega
  simp only [List.getD_eq_getElem?_getD,List.getElem?_eq_getElem index,Option.getD_some] at monic
  rw [← List.getLast_eq_getElem nonempty] at monic
  simpa only [monic] using List.dropLast_append_getLast nonempty

theorem shape_degree (ell : Nat) (kernel : List Int) (accepted : (shape ell kernel).accepted=true) :
    kernel.dropLast.length=(ell-1)/2 := by
  have length := ((shape_accepted_iff ell kernel).mp accepted).1
  simp only [List.length_dropLast]
  omega

theorem shape_positive (ell : Nat) (level : 3 ≤ ell) (kernel : List Int) (accepted : (shape ell kernel).accepted=true) :
    0 < kernel.dropLast.length := by
  rw [shape_degree ell kernel accepted]
  omega

theorem shape_cost (ell coefficientBits : Nat) (kernel : List Int)
    (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits) :
    (shape ell kernel).work ≤ shapeBudget ell coefficientBits kernel.length := by
  let bits := shapeBits ell coefficientBits kernel.length
  have small : ∀ n : Nat, n ≤ ell+kernel.length+4 → (n : Int).natAbs.size ≤ bits := by
    intro n hn
    simp only [Int.natAbs_natCast]
    have := Nat.size_le_size hn
    dsimp only [bits,shapeBits]
    omega
  have first := charge_bound ell 1 bits (small ell (by omega)) (small 1 (by omega))
  have second := charge_bound (ell-1 : Nat) 2 bits (small _ (by omega)) (small 2 (by omega))
  have third := charge_bound ((ell-1)/2 : Nat) 1 bits (small _ (by omega)) (small 1 (by omega))
  have fourth := charge_bound kernel.length ((ell-1)/2+1 : Nat) bits (small _ (by omega)) (small _ (by omega))
  have fifth := charge_bound kernel.length 1 bits (small _ (by omega)) (small 1 (by omega))
  have leading := SEAVeluHeadWork.lookup_bits kernel coefficientBits (kernel.length-1) bounded
  have sixth := charge_bound (kernel.getD (kernel.length-1) 0) 1 bits
    (leading.trans (by dsimp only [bits,shapeBits]; omega)) (small 1 (by omega))
  unfold shape
  dsimp only
  split_ifs <;> dsimp only <;> unfold shapeBudget <;> change _ ≤ 6*(2*bits+1)^2+15 <;> omega

end Cryptopals.SEAElkiesCheckedGuards
