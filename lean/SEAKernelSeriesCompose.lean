import SEAKernelSeriesCost
import SEAKernelSeriesMeaning
import SEAKernelSeriesCompletion

set_option autoImplicit false
set_option Elab.async false

/-! Complete logarithm → exponential composition with actual intermediate
arrays and retained failed work. Its field meaning is derived from both
loops, without an assumed recurrence or successful-prefix cost premise. -/
namespace Cryptopals.SEAKernelSeriesCompose

open SEAKernelSeriesPrograms SEAElkiesKernelSeriesExtraction

structure Frame where
  logarithm : Cells
  exponential : Cells

def Valid (p : Nat) (state : Frame) : Prop := Canonical p state.logarithm ∧ Canonical p state.exponential

def afterLog (csharp : Bool) (p degree : Nat) (logarithm : Cells) : SEAWorkResult.Result Frame :=
  let done := SEAKernelSeriesPrograms.exponential csharp p degree logarithm
  ⟨done.value.map (fun coefficients => ⟨logarithm,coefficients⟩),done.work+3⟩

def compute (logCsharp expCsharp : Bool) (p ell degree : Nat) (coordinateSum : Int) (source target : Cells) :
    SEAWorkResult.Result Frame :=
  SEAWorkResult.bind (SEAKernelSeriesPrograms.logarithm logCsharp p ell degree coordinateSum source target)
    (afterLog expCsharp p degree)

def budget (p inputBits ell degree : Nat) : Nat :=
  logBudget p inputBits ell degree (degree-1)+expBudget p degree degree+4

attribute [local irreducible] SEAKernelSeriesPrograms.logarithm SEAKernelSeriesPrograms.exponential
attribute [local irreducible] logBudget expBudget

theorem after_log_bounded (csharp : Bool) (p degree : Nat) (large : 1<p) (logarithm : Cells) (valid : Canonical p logarithm) :
    SEAWorkResult.Bounded (Valid p) (expBudget p degree degree+3) (afterLog csharp p degree logarithm) := by
  have done := SEAKernelSeriesCost.exponential_complete_bounded csharp p degree large logarithm valid
  refine ⟨Nat.add_le_add_right done.1 3,?_⟩
  intro answer returned
  dsimp only [afterLog] at returned
  cases found : (SEAKernelSeriesPrograms.exponential csharp p degree logarithm).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some coefficients =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    rw [← returned]
    exact ⟨valid,done.2 coefficients found⟩

theorem complete_bounded (logCsharp expCsharp : Bool) (p inputBits ell degree : Nat) [Fact (Nat.Prime p)]
    (level : degree ≤ ell) (coordinateSum : Int) (fits : coordinateSum.natAbs.size ≤ inputBits)
    (source target : Cells) (hs : Canonical p source) (ht : Canonical p target) :
    SEAWorkResult.Bounded (Valid p) (budget p inputBits ell degree)
      (compute logCsharp expCsharp p ell degree coordinateSum source target) := by
  have first := SEAKernelSeriesCost.logarithm_complete_bounded logCsharp p inputBits ell degree
    (Fact.out : Nat.Prime p).pos level coordinateSum fits source target hs ht
  have combined := SEAWorkResult.bind_bounded (Canonical p) (Valid p)
    (logBudget p inputBits ell degree (degree-1)) (expBudget p degree degree+3) _ _ first
    (fun cells valid => after_log_bounded expCsharp p degree (Fact.out : Nat.Prime p).one_lt cells valid)
  apply SEAWorkResult.bounded_mono _ _ _ _ combined
  unfold budget
  omega

theorem complete_cost (logCsharp expCsharp : Bool) (p inputBits ell degree : Nat) [Fact (Nat.Prime p)]
    (level : degree ≤ ell) (coordinateSum : Int) (fits : coordinateSum.natAbs.size ≤ inputBits)
    (source target : Cells) (hs : Canonical p source) (ht : Canonical p target) :
    (compute logCsharp expCsharp p ell degree coordinateSum source target).work ≤ budget p inputBits ell degree :=
  (complete_bounded logCsharp expCsharp p inputBits ell degree level coordinateSum fits source target hs ht).1

theorem returned_witness (logCsharp expCsharp : Bool) (p ell degree : Nat) (coordinateSum : Int) (source target : Cells)
    (after : Frame) (returned : (compute logCsharp expCsharp p ell degree coordinateSum source target).value=some after) :
    ∃ logarithm coefficients,
      (SEAKernelSeriesPrograms.logarithm logCsharp p ell degree coordinateSum source target).value=some logarithm ∧
      (SEAKernelSeriesPrograms.exponential expCsharp p degree logarithm).value=some coefficients ∧
      after=⟨logarithm,coefficients⟩ := by
  obtain ⟨logarithm,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
  dsimp only [afterLog] at later
  cases found : (SEAKernelSeriesPrograms.exponential expCsharp p degree logarithm).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at later
  | some coefficients =>
    simp only [found,Option.map_some,Option.some.injEq] at later
    exact ⟨logarithm,coefficients,earlier,found,later.symm⟩

theorem return_iff_characteristic (logCsharp expCsharp : Bool) (p ell degree : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (coordinateSum : Int) (source target : Cells) :
    (∃ after, (compute logCsharp expCsharp p ell degree coordinateSum source target).value=some after) ↔ 2*degree<p := by
  constructor
  · rintro ⟨after,returned⟩
    obtain ⟨logarithm,_,first,_,_⟩ := returned_witness logCsharp expCsharp p ell degree coordinateSum source target after returned
    exact (SEAKernelSeriesCompletion.logarithm_return_iff_characteristic logCsharp p ell degree large coordinateSum source target).mp
      ⟨logarithm,first⟩
  · intro bound
    obtain ⟨logarithm,first⟩ := (SEAKernelSeriesCompletion.logarithm_return_iff_characteristic logCsharp p ell degree large coordinateSum source target).mpr bound
    obtain ⟨coefficients,second⟩ := (SEAKernelSeriesCompletion.exponential_return_iff_characteristic expCsharp p degree logarithm).mpr (by omega)
    refine ⟨⟨logarithm,coefficients⟩,?_⟩
    rw [compute,SEAWorkResult.bind_success _ _ logarithm first]
    simp only [afterLog,second,Option.map_some]

theorem crossed_characteristic_rejects (logCsharp expCsharp : Bool) (p ell degree : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (coordinateSum : Int) (source target : Cells) (crossed : p ≤ 2*degree) :
    (compute logCsharp expCsharp p ell degree coordinateSum source target).value=none := by
  cases found : (compute logCsharp expCsharp p ell degree coordinateSum source target).value with
  | none => rfl
  | some after =>
    have bound := (return_iff_characteristic logCsharp expCsharp p ell degree large coordinateSum source target).mp ⟨after,found⟩
    omega

theorem returned_logarithm (logCsharp expCsharp : Bool) (p ell degree : Nat) [Fact (Nat.Prime p)] (positive : 1 ≤ degree)
    (coordinateSum : Int) (source target : Cells) (after : Frame)
    (returned : (compute logCsharp expCsharp p ell degree coordinateSum source target).value=some after)
    (i : Nat) (within : i ≤ degree) :
    (after.logarithm i : ZMod p)=elkiesLogarithm ell (coordinateSum : ZMod p)
      (fun k => (source k : ZMod p)) (fun k => (target k : ZMod p)) i := by
  obtain ⟨logarithm,coefficients,first,_,rfl⟩ := returned_witness logCsharp expCsharp p ell degree coordinateSum source target after returned
  exact SEAKernelSeriesMeaning.logarithm_returned_coefficient logCsharp p ell degree positive coordinateSum source target logarithm first i within

theorem returned_exponential (logCsharp expCsharp : Bool) (p ell degree : Nat) [Fact (Nat.Prime p)] (positive : 1 ≤ degree)
    (coordinateSum : Int) (source target : Cells) (after : Frame)
    (returned : (compute logCsharp expCsharp p ell degree coordinateSum source target).value=some after)
    (i : Nat) (within : i ≤ degree) :
    (after.exponential i : ZMod p)=expStream
      (elkiesLogarithm ell (coordinateSum : ZMod p) (fun k => (source k : ZMod p)) (fun k => (target k : ZMod p))) i := by
  obtain ⟨logarithm,coefficients,first,second,rfl⟩ := returned_witness logCsharp expCsharp p ell degree coordinateSum source target after returned
  rw [SEAKernelSeriesMeaning.exponential_returned_coefficient expCsharp p degree logarithm coefficients second i within]
  apply SEAKernelSeriesMeaning.exponential_prefix_congr p degree _ _ _ i within
  intro k inside
  exact SEAKernelSeriesMeaning.logarithm_returned_coefficient logCsharp p ell degree positive coordinateSum source target logarithm first k inside

end Cryptopals.SEAKernelSeriesCompose
