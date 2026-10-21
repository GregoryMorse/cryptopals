import SEAControllerFallback
import SchoofSourceCRT
import SchoofPrimeSearch

set_option autoImplicit false

/-! Refined SEA observations fed to the source-shaped manual CRT program.
This route computes modular inverses with the verified extended-Euclid
routine, rather than receiving inverse certificates as premises. -/
namespace Cryptopals.SEAControllerExactCompletion

open SEAControllerFallback
open SchoofSourceCRT

def sourceResidue (o : Observation) : Residue :=
  { ell := o.ell.toNat, value := (chosen o % o.ell).toNat }

def sourceResidues (schoof : Int → Int)
    (observations : List Observation) : List Residue :=
  (refineAll schoof observations).map sourceResidue

/-- Arithmetic properties of the selected auxiliary-prime prefix.  The
recursive modulus is the product of the primes already visited. -/
def PrimeReady : List Observation → Nat → Prop
  | [], _ => True
  | o :: rest, modulus =>
      0 < o.ell ∧ Nat.Prime o.ell.toNat ∧
        modulus.Coprime o.ell.toNat ∧
        PrimeReady rest (modulus * o.ell.toNat)

theorem primeReady_of_valid_prefix (observations : List Observation)
    (field previous modulus : Nat)
    (positive : ∀ o ∈ observations, 0 < o.ell)
    (valid : SchoofPrimeSearch.ValidPrefix field previous modulus
      (observations.map (fun o => o.ell.toNat))) :
    PrimeReady observations modulus := by
  induction observations generalizing previous modulus with
  | nil => trivial
  | cons o rest ih =>
      rcases valid with ⟨prime, _, _, _, coprime, tailValid⟩
      exact ⟨positive o (by simp), prime, coprime,
        ih _ _ (fun item member => positive item (by simp [member]))
          tailValid⟩

theorem sourceResidues_ells (schoof : Int → Int)
    (observations : List Observation) :
    (sourceResidues schoof observations).map Residue.ell =
      observations.map (fun o => o.ell.toNat) := by
  have preserved := refineAll_preserves_auxiliaries schoof observations
  have cast := congrArg (List.map Int.toNat) preserved
  simpa [sourceResidues, sourceResidue, List.map_map,
    Function.comp_def] using cast

theorem refined_source_residues_valid (actual : Int)
    (schoof : Int → Int) (observations : List Observation)
    (retains : ∀ o ∈ observations, Retains actual o)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell % o.ell)
    (ready : PrimeReady observations 1) :
    ValidResidues actual (sourceResidues schoof observations) 1 := by
  have validFrom (remaining : List Observation) (modulus : Nat)
      (kept : ∀ o ∈ remaining, Retains actual o)
      (schoofExact : ∀ o ∈ remaining,
        actual % o.ell = schoof o.ell % o.ell)
      (primeReady : PrimeReady remaining modulus) :
      ValidResidues actual (sourceResidues schoof remaining) modulus := by
    induction remaining generalizing modulus with
    | nil => trivial
    | cons o rest ih =>
        rcases primeReady with ⟨positive, prime, coprime, tailReady⟩
        let refined := refine schoof o
        have ellEq : refined.ell = o.ell := by
          by_cases h : 1 < o.candidates.length <;> simp [refined, refine, h]
        have chosenCorrect : actual % o.ell = chosen refined % o.ell :=
          chosen_refined_correct actual schoof o
            (kept o (by simp)) (schoofExact o (by simp))
        have ellCast : ((o.ell.toNat : Nat) : Int) = o.ell :=
          Int.toNat_of_nonneg (le_of_lt positive)
        have valueNonnegative : 0 ≤ chosen refined % o.ell :=
          Int.emod_nonneg _ (ne_of_gt positive)
        have valueUnder : chosen refined % o.ell < o.ell :=
          Int.emod_lt_of_pos _ positive
        have inRange : (sourceResidue refined).value <
            (sourceResidue refined).ell := by
          dsimp [sourceResidue]
          rw [ellEq]
          have : (chosen refined % o.ell).toNat < o.ell.toNat := by
            exact (Int.toNat_lt_toNat positive).mpr valueUnder
          exact this
        have residueCorrect : actual % ((sourceResidue refined).ell : Int) =
            (sourceResidue refined).value := by
          dsimp [sourceResidue]
          rw [ellEq, ellCast, chosenCorrect]
          exact (Int.toNat_of_nonneg valueNonnegative).symm
        simp only [sourceResidues, refineAll, List.map_cons,
          ValidResidues]
        refine ⟨?_, ?_, inRange, residueCorrect, ?_⟩
        · change Nat.Prime refined.ell.toNat
          rw [ellEq]
          exact prime
        · change modulus.Coprime refined.ell.toNat
          rw [ellEq]
          exact coprime
        · have next : PrimeReady rest
              (modulus * (sourceResidue refined).ell) := by
            simpa [sourceResidue, ellEq] using tailReady
          exact ih _ (fun item member => kept item (by simp [member]))
            (fun item member => schoofExact item (by simp [member]))
            next
  exact validFrom observations 1 retains exact ready

/-- On the full selected prefix, exact Schoof refinement and the verified
manual CRT program recover the actual trace.  The finite prime prefix and
retained-residue facts are explicit input obligations. -/
theorem source_fallback_recovers_actual (actual : Int)
    (schoof : Int → Int) (observations : List Observation)
    (bound : Nat)
    (retains : ∀ o ∈ observations, Retains actual o)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell % o.ell)
    (ready : PrimeReady observations 1)
    (wide : 2 * bound <
      ((sourceResidues schoof observations).map Residue.ell).prod)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound)
    (accepted : actual.natAbs ≤ bound) :
    recover (sourceResidues schoof observations) bound bound = some actual := by
  exact recover_bounded_trace actual _ bound bound
    (refined_source_residues_valid actual schoof observations
      retains exact ready) wide lower upper accepted

/-- The verified bounded prime search supplies all prime, coprimality and
width obligations for the exact-completion CRT.  The caller must show that
the observed auxiliary list is the returned prefix, that each accepted
branch retains the actual residue, and that exact Schoof computes it. -/
theorem selected_prefix_fallback_recovers_actual (actual : Int)
    (schoof : Int → Int) (field bound : Nat)
    (observations : List Observation) (selectedPrimes : List Nat) (final : Nat)
    (selected : SchoofPrimeSearch.selectPrefix field bound
      (Nat.size (2 * bound)) 2 1 = some (selectedPrimes, final))
    (samePrefix : observations.map (fun o => o.ell.toNat) = selectedPrimes)
    (positive : ∀ o ∈ observations, 0 < o.ell)
    (retains : ∀ o ∈ observations, Retains actual o)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell % o.ell)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound)
    (accepted : actual.natAbs ≤ bound) :
    recover (sourceResidues schoof observations) bound bound = some actual := by
  obtain ⟨found, finish, returned, valid, product, wide, _⟩ :=
    SchoofPrimeSearch.default_prefix_exists field bound
  have pairEq : (found, finish) = (selectedPrimes, final) :=
    Option.some.inj (returned.symm.trans selected)
  have foundEq : found = selectedPrimes := congrArg Prod.fst pairEq
  have validObserved : SchoofPrimeSearch.ValidPrefix field 2 1
      (observations.map (fun o => o.ell.toNat)) := by
    simpa [samePrefix, ← foundEq] using valid
  have ready := primeReady_of_valid_prefix observations field 2 1
    positive validObserved
  have wideObserved : 2 * bound <
      ((sourceResidues schoof observations).map Residue.ell).prod := by
    rw [sourceResidues_ells, samePrefix, ← foundEq]
    simpa [product] using wide
  exact source_fallback_recovers_actual actual schoof observations bound
    retains exact ready wideObserved lower upper accepted

end Cryptopals.SEAControllerExactCompletion
