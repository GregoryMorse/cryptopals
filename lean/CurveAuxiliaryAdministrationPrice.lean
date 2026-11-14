import CurveAuxiliaryGeneratedBounds
import CurveAuxiliaryResolvePrices

set_option autoImplicit false
set_option Elab.async false

/-! Selected-list administration transported to count/maximum envelopes.
Exact per-auxiliary generation/residue prices remain explicit R9.2 leaves,
not externally supplied fees. Both verification policies are retained. -/
namespace Cryptopals.CurveAuxiliaryAdministrationPrice

def bits (count maximum : Nat) : Nat := maximum.size+(count+1).size+4

def pendingPrice (count maximum : Nat) : Nat :=
  let width := count.size+2+maximum.size
  SEAPendingIndexWork.scanBudget width count+SEACrtOrderingWork.rowsBudget width count count+
    count^2*SEAPendingIndexProgram.arrayReadBudget count+2*count+8

def readPrice (count : Nat) : Nat := 2*(2*count.size+1)^2+4
def slotPrice (count maximum : Nat) : Nat := readPrice count+2*(2*(2*maximum.size+1)+1)^2+2*count+8
def refinementCounterPrice (count : Nat) : Nat := (2*(count.size+1)+1)^2
def counterPrice (p count limit : Nat) : Nat :=
  SEAControllerCollectionCallWork.incrementBudget (2*count*(min p p.size*limit)) (min p p.size*limit)
def overhead (count maximum : Nat) : Nat := SEAObservationCollectionWork.overhead (bits count maximum) count
def cachePrice (verified : Bool) (count maximum : Nat) : Nat :=
  if verified then SEAObservationCacheReadWork.budget (2*maximum.size+count.size+2) count count else 0

variable {p : Nat} [Fact (Nat.Prime p)]

noncomputable def refinementLeaf (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p) : Nat :=
  if config.verifyObservations then 0 else SEAObservationStepContext.exactBudget config step

attribute [local irreducible] SEAObservationStepWork.budget SEAObservationStepContext.exactBudget

theorem bits_bound (selected : List (SchoofPrimeResidue.Auxiliary p)) (count maximum : Nat)
    (length : selected.length ≤ count) (bounded : SEAObservationCollectionWork.maximum selected ≤ maximum) :
    SEAObservationCollectionWork.bits selected ≤ bits count maximum := by
  have countBits := Nat.size_le_size (Nat.add_le_add_right length 1)
  have maximumBits := Nat.size_le_size bounded
  unfold SEAObservationCollectionWork.bits bits
  omega

theorem pending_bound (selected : List (SchoofPrimeResidue.Auxiliary p)) (count maximum : Nat)
    (length : selected.length ≤ count) (bounded : SEAObservationCollectionWork.maximum selected ≤ maximum) :
    SEAUniformAdministration.pendingPrice selected ≤ pendingPrice count maximum := by
  have countBits := Nat.size_le_size length
  have maximumBits := Nat.size_le_size bounded
  unfold SEAUniformAdministration.pendingPrice pendingPrice SEAPendingIndexWork.scanBudget SEAPendingIndexWork.scanUnit
    SEACrtOrderingWork.rowsBudget SEACrtOrderingWork.insertBudget SEACrtOrderingWork.unitBudget
    SEACrtOrderingWork.administration SEAPendingIndexProgram.arrayReadBudget
  dsimp only
  gcongr

theorem read_bound (selected : List (SchoofPrimeResidue.Auxiliary p)) (count : Nat) (length : selected.length ≤ count) :
    SEAUniformAdministration.readPrice selected ≤ readPrice count := by
  have countBits := Nat.size_le_size length
  unfold SEAUniformAdministration.readPrice readPrice
  gcongr

theorem slot_bound (selected : List (SchoofPrimeResidue.Auxiliary p)) (count maximum : Nat)
    (length : selected.length ≤ count) (bounded : SEAObservationCollectionWork.maximum selected ≤ maximum) :
    SEAUniformAdministration.slotPrice selected ≤ slotPrice count maximum := by
  have read := read_bound selected count length
  have maximumBits := Nat.size_le_size bounded
  unfold SEAUniformAdministration.slotPrice slotPrice
  gcongr

theorem refinement_counter_bound (selected : List (SchoofPrimeResidue.Auxiliary p)) (count : Nat) (length : selected.length ≤ count) :
    SEAUniformAdministration.refinementCounterPrice selected ≤ refinementCounterPrice count := by
  have countBits := Nat.size_le_size length
  unfold SEAUniformAdministration.refinementCounterPrice refinementCounterPrice
  gcongr

theorem counter_bound (selected : List (SchoofPrimeResidue.Auxiliary p)) (count limit : Nat) (length : selected.length ≤ count) :
    SEAUniformAdministration.counterPrice selected limit ≤ counterPrice p count limit := by
  have cap : SEAUniformAdministration.counterCap selected limit ≤ 2*count*(min p p.size*limit) := by
    unfold SEAUniformAdministration.counterCap SEAUniformAdministration.matchCap
    gcongr
  have capBits := Nat.size_le_size cap
  unfold SEAUniformAdministration.counterPrice counterPrice SEAControllerCollectionCallWork.incrementBudget
  dsimp only [SEAUniformAdministration.matchCap]
  gcongr

theorem residue_bound (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (selected : List (SchoofPrimeResidue.Auxiliary p)) (count maximum : Nat)
    (length : selected.length ≤ count) (bounded : SEAObservationCollectionWork.maximum selected ≤ maximum) :
    SEAUniformAdministration.residuePrice config selected step ≤
      refinementLeaf config step+cachePrice config.verifyObservations count maximum+3 := by
  have countBits := Nat.size_le_size length
  have maximumBits := Nat.size_le_size bounded
  unfold SEAUniformAdministration.residuePrice refinementLeaf cachePrice
  split
  · simp only [Nat.zero_add]
    unfold SEAObservationCacheReadWork.budget SEAObservationCacheReadWork.administration
    gcongr
  · simp only [Nat.add_zero,Nat.le_refl]

theorem advance_bound (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (selected : List (SchoofPrimeResidue.Auxiliary p)) (count maximum : Nat)
    (length : selected.length ≤ count) (bounded : SEAObservationCollectionWork.maximum selected ≤ maximum) :
    SEAObservationCollectionWork.advanceBudget config step (SEAObservationCollectionWork.bits selected) selected.length ≤
      SEAObservationStepWork.budget config step+overhead count maximum := by
  have room := bits_bound selected count maximum length bounded
  unfold SEAObservationCollectionWork.advanceBudget overhead SEAObservationCollectionWork.overhead
    SEAObservationCacheWork.budget SEAObservationOrdinaryWork.budget
  gcongr

end Cryptopals.CurveAuxiliaryAdministrationPrice
