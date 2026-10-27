import SchoofFreshDivisionWork
import SchoofFactorChildConstruction
import SchoofRetainedAttemptWork

set_option autoImplicit false

/-! Actual fresh odd-prime preparation. The working height includes the
original signed curve coefficients, because both torsion constructors
reduce the raw cubic and raw a, rather than a pre-normalized substitute.
Every modulus guard and input contract is derived from the manual
division-polynomial output. No initial component or successful scan is
supplied by a caller. -/
namespace Cryptopals.SchoofFreshPrimeContext

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofPointRuntime SchoofFactorChildConstruction

structure Parameters (p height : Nat) [Fact (Nat.Prime p)] where
  csharp : Bool
  a : Int
  b : Int
  large : 3 < p
  within : p < 2^height
  aBound : a.natAbs.size ≤ height
  bBound : b.natAbs.size ≤ height
  index : Nat
  indexLarge : 2 < index
  indexOdd : index%2=1
  indexPrime : Nat.Prime index
  indexPrimeToField : (index : ZMod p)≠0

variable {p height : Nat} [Fact (Nat.Prime p)]

def ell (args : Parameters p height) : Nat := args.index
def width (args : Parameters p height) : Nat := (ell args)^2+1
def cubic (args : Parameters p height) : List Int := [args.b,args.a,0,1]

theorem auxiliary_large (args : Parameters p height) : 2 < ell args := by
  exact args.indexLarge

theorem auxiliary_odd (args : Parameters p height) : ell args%2=1 := by
  exact args.indexOdd

theorem wide (args : Parameters p height) : 4 ≤ width args := by
  have := auxiliary_large args
  unfold width
  nlinarith

theorem cubic_bounded (args : Parameters p height) : Bounded height (width args) (cubic args) := by
  have room := wide args
  have heightPositive : 1 ≤ height := by
    by_contra h
    have within := args.within
    have large := args.large
    have : height=0 := by omega
    simp only [this,pow_zero] at within
    omega
  refine ⟨by simpa only [cubic,List.length_cons,List.length_nil] using room,?_⟩
  intro value member
  simp only [cubic,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl|rfl|rfl
  · exact args.bBound
  · exact args.aBound
  · change 0 ≤ height; omega
  · change 1 ≤ height; exact heightPositive

noncomputable def raw (args : Parameters p height) : Input p height (width args) where
  values := SchoofFreshDivisionWork.coefficients p args.large args.a args.b (ell args)
  canonical := SchoofFreshDivisionWork.coefficient_canonical p args.large args.a args.b (ell args)
  long := by
    rw [SchoofFreshDivisionWork.coefficient_length p args.large args.a args.b (ell args)
      (auxiliary_large args) (auxiliary_odd args) args.indexPrimeToField]
    have := auxiliary_large args
    have square : 9 ≤ (ell args)^2 := by nlinarith
    omega
  bounded := SchoofFreshDivisionWork.coefficient_bounded p height args.large args.within args.a args.b (ell args)

noncomputable def context (args : Parameters p height) : Context p height (width args) :=
  SchoofPreparedStartContracts.context args.csharp args.within (raw args).values.dropLast (cubic args)
    (inputLead (raw args)) (input_lead_nonzero (raw args))
    (by have := (raw args).long; simp only [List.length_dropLast]; omega)
    (by rw [input_encoding]; exact (raw args).bounded) (cubic_bounded args)

theorem degree_exact (args : Parameters p height) : (context args).initial.length=((ell args)^2-1)/2 := by
  change (SchoofModulusConstructionWork.low p (raw args).values.dropLast _ _).length=_
  rw [SchoofModulusConstructionWork.low_length,List.length_dropLast]
  have length := SchoofFreshDivisionWork.coefficient_length p args.large args.a args.b (ell args)
    (auxiliary_large args) (auxiliary_odd args) args.indexPrimeToField
  change (raw args).values.length=_ at length
  omega

theorem room (args : Parameters p height) : (context args).initial.length+1≤width args := by
  change (SchoofModulusConstructionWork.low p (raw args).values.dropLast _ _).length+1≤_
  rw [SchoofModulusConstructionWork.low_length,List.length_dropLast]
  have := (raw args).long
  have := (raw args).bounded.1
  omega

noncomputable def original (args : Parameters p height) : Polynomial (ZMod p) :=
  (shortCurve (args.a : ZMod p) (args.b : ZMod p)).preΨ (ell args : Int)

theorem raw_meaning (args : Parameters p height) : denote p (raw args).values=original args :=
  SchoofFreshDivisionWork.coefficient_meaning p args.large args.a args.b (ell args)
    (by have := auxiliary_large args; omega) (auxiliary_odd args)

theorem modulus_meaning (args : Parameters p height) :
    denote p ((context args).initial++[1])=original args*
      C (SchoofReferenceProductWork.inverse p (inputLead (raw args)) (input_lead_nonzero (raw args)) : ZMod p) := by
  have scaled := normalized_polynomial_is_scaled p ((raw args).values.dropLast++[inputLead (raw args)])
    (SchoofReferenceProductWork.inverse p (inputLead (raw args)) (input_lead_nonzero (raw args)))
  rw [SchoofModulusConstructionWork.scaled_monic_encoding p _ _ _
    (SchoofReferenceProductWork.inverse_law p _ _),input_encoding] at scaled
  change denote p ((context args).initial++[1])=denote p (raw args).values*C
    (SchoofReferenceProductWork.inverse p (inputLead (raw args)) (input_lead_nonzero (raw args)) : ZMod p) at scaled
  rw [raw_meaning] at scaled
  exact scaled

theorem modulus_divides_original (args : Parameters p height) :
    denote p ((context args).initial++[1])∣original args := by
  refine ⟨C (inputLead (raw args) : ZMod p),?_⟩
  rw [modulus_meaning,_root_.mul_assoc,← map_mul,_root_.mul_comm (SchoofReferenceProductWork.inverse p _ _ : ZMod p),
    SchoofReferenceProductWork.inverse_law,map_one,_root_.mul_one]

noncomputable def input (args : Parameters p height) : SchoofRetainedAttemptWork.Inputs (context args) where
  wide := by have := wide args; omega
  field := p
  ell := ell args
  fieldBits := height
  indexBits := (ell args).size
  fieldBound := by simpa only [Int.natAbs_natCast] using Nat.size_le.mpr args.within
  indexBound := Nat.le_refl _
  a := args.a
  aBound := ⟨by have := wide args; simp only [List.length_singleton]; omega,
    by intro value member; rw [List.mem_singleton] at member; simpa only [member] using args.aBound⟩

theorem cubic_meaning (args : Parameters p height) :
    denote p (cubic args)=SchoofSourceSplitSelection.poly p [args.b,args.a,0,1] := rfl

theorem preparation_cost (args : Parameters p height) :
    SchoofWeightedMemoBounds.total (SchoofFreshDivisionWork.compute args.csharp p args.a args.b (ell args)) ≤
      SchoofFreshDivisionWork.budget args.csharp height height (ell args) :=
  SchoofFreshDivisionWork.complete_cost args.csharp p height height args.large args.within args.a args.b
    (ell args) args.aBound args.bBound

theorem normalization_cost (args : Parameters p height) :
    SchoofModulusConstructionWork.cost args.csharp p (raw args).values.dropLast (inputLead (raw args))
        (input_lead_nonzero (raw args)) ≤
      SchoofModulusConstructionWork.budget args.csharp height (width args) := by
  apply SchoofModulusConstructionWork.cost_bound args.csharp p height (width args) args.within
  rw [input_encoding]
  exact (raw args).bounded

end Cryptopals.SchoofFreshPrimeContext
